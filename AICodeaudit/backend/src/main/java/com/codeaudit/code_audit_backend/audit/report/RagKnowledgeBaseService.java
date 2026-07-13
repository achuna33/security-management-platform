package com.codeaudit.code_audit_backend.audit.report;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.RagBuildHistory;
import com.codeaudit.code_audit_backend.entity.RagBuildCheckpoint;
import com.codeaudit.code_audit_backend.entity.RagKbCreateConfig;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.RagBuildCheckpointRepository;
import com.codeaudit.code_audit_backend.repository.RagBuildHistoryRepository;
import com.codeaudit.code_audit_backend.repository.RagKbCreateConfigRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.DifyWorkflowSyncService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import com.codeaudit.code_audit_backend.utils.DifyDslPaths;
import com.codeaudit.code_audit_backend.utils.FileSystemUtils;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.utils.RepoRootResolver;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

@Service
@RequiredArgsConstructor
@Slf4j
public class RagKnowledgeBaseService {

    private static final String DEFAULT_DIFY_BASE = "http://localhost:80";
    private static final int MAX_TEXT_SNIPPETS = 80;
    private static final int MAX_ROUNDS_PER_SECTION = 3;
    private static final double MIN_CONFIDENCE = 0.8d;
    private static final String SECTION_META_PREFIX = "DIFY_KB_SECTION_META_";
    private static final int MAX_SECTION_CONTENT_LENGTH = 3200;
    private static final long TOKEN_THROTTLE_MS = 250L;
    private static final String SECTION_PROMPT_TEMPLATE = "prompts/rag/section-question-v2.txt";
    private static final String READ_MANIFEST_TEMPLATE = "prompts/rag/read-manifest.txt";
    private static final String READ_FOLLOWUP_TEMPLATE = "prompts/rag/read-followup.txt";
    private static final String WRITE_FINAL_TEMPLATE = "prompts/rag/write-final-md.txt";
    private static final String MODEL_LEVEL_INPUT_KEY = "Model_LEVEL";
    private static final String MODEL_LEVEL_RAG = "RAG";
    private static final String LLM_MODEL_INPUT_KEY = "llm_model";  // Dify 工作流中接收模型名的变量
    private static final String ROUND_SYNTHESIS_TEMPLATE = "prompts/rag/round-synthesis.txt";
    private static final String[] ROUND_TEMPLATES = {
            "prompts/rag/round-1-identity.txt",
            "prompts/rag/round-2-api.txt",
            "prompts/rag/round-3-business.txt",
            "prompts/rag/round-4-security.txt",
            "prompts/rag/round-5-data.txt"
    };
    private static final String[] ROUND_LABELS = {
            "项目身份与架构", "API入口层", "业务逻辑与领域", "安全与认证", "数据访问与集成"
    };
    private static final SemanticFileClassifier.Role[] ROUND_ROLES = {
            SemanticFileClassifier.Role.IDENTITY,
            SemanticFileClassifier.Role.API,
            SemanticFileClassifier.Role.BUSINESS,
            SemanticFileClassifier.Role.SECURITY,
            SemanticFileClassifier.Role.DATA
    };
    private static final int MAX_FILES_PER_ROUND_SEMANTIC = 15;
    private static final int MAX_DECOMPILED_CLASSES = 60;
    private static final int MIN_ROUND_RESPONSE_CHARS = 80;
    private static final String LEGACY_CHECKPOINT_KEY_PREFIX = "RAG_BUILD_CHECKPOINT_";
    private static final String ERROR_UPLOAD_MD_FAILED = "UPLOAD_MD_FAILED";
    private static final String ERROR_KB_INIT_FAILED = "KB_INIT_FAILED";
    private static final String ERROR_WORKFLOW_DSL_SYNC_FAILED = "WORKFLOW_DSL_SYNC_FAILED";
    private static final long CHECKPOINT_EXPIRY_MS = 24L * 60 * 60 * 1000; // 24 小时
    private static final String KB_MD_READY_PREFIX = "KB_MD_READY_";
    /** Dify 列表分页上限（每页 100，最多扫 20 页） */
    private static final int DATASET_LIST_PAGE_LIMIT = 100;
    private static final int DATASET_LIST_MAX_PAGES = 20;
    // ── 项目规模自适应 ─────────────────────────────────────────────────────────
    private static final int SCALE_MEDIUM_THRESHOLD = 50;   // snippet 数超过此值进入中型模式
    private static final int SCALE_LARGE_THRESHOLD  = 200;  // snippet 数超过此值进入大型模式
    private static final int BATCH_SIZE_MEDIUM = 20;        // 中型：每批最多文件数
    private static final int BATCH_SIZE_LARGE  = 25;        // 大型：每批最多文件数（内容更短）
    private static final int MAX_BATCHES_PER_ROUND = 5;     // 每轮最多批次数（保护 token 预算）
    private static final int CONTENT_LIMIT_MEDIUM = 1800;   // 中型模式：每文件字符数
    private static final int CONTENT_LIMIT_LARGE  = 450;    // 大型模式：仅方法签名

    private enum ProjectScale { SMALL, MEDIUM, LARGE }
    private static final int MAX_EVIDENCE_SNIPPET_CHARS = 320;
    private static final int MAX_READ_ROUNDS = 6;
    private static final int MAX_FILES_PER_ROUND = 8;
    private static final int MAX_FILE_CHARS = 4000;
    private static final int MAX_TOTAL_SUPPLIED_FILES = 40;
    private static final int MAX_MANIFEST_TOTAL = 200;
    private static final int MAX_DIR_TREE_DISPLAY = 300;
    private static final int MAX_READ_PROMPT_CHARS_PER_DIALOG = 14000;
    private static final int MAX_MANIFEST_ITEMS_PER_DIALOG = 35;
    private static final Set<String> TEXT_EXTENSIONS = new HashSet<>(Arrays.asList(
            ".java", ".kt", ".scala", ".groovy",
            ".ts", ".tsx", ".js", ".jsx",
            ".py", ".rb", ".php", ".go", ".rs", ".cs", ".cpp", ".c", ".h",
            ".xml", ".json", ".yaml", ".yml", ".properties", ".toml", ".ini", ".conf",
            ".md", ".txt", ".adoc", ".rst", ".sql",
            ".sh", ".bat", ".ps1", ".gradle", ".tf", ".hcl",
            ".html", ".css", ".scss"
    ));

    private final EnvVariableRepository envVariableRepository;
    private final ProjectConfigService projectConfigService;
    private final KnowledgeBaseMdBuilder mdBuilder;
    private final PromptTemplateService promptTemplateService;
    private final RagBuildHistoryRepository ragBuildHistoryRepository;
    private final RagBuildCheckpointRepository ragBuildCheckpointRepository;
    private final RagKbCreateConfigRepository ragKbCreateConfigRepository;
    private final ProjectRepository projectRepository;
    private final DifyWorkflowSyncService difyWorkflowSyncService;
    private final AiChatSessionService aiChatSessionService;
    private final AiAuditLogService aiAuditLogService;
    private final ThreadLocal<Long> ragProjectContext = new ThreadLocal<>();
    /** RAG 构建专用 DB 会话（scene=rag_build）；Dify user 仍为 project-{id} */
    private final ThreadLocal<AiChatSession> ragChatSession = new ThreadLocal<>();
    /** 按项目串行化 Dataset 解析/创建，避免并发重复 POST */
    private final ConcurrentHashMap<Long, Object> projectDatasetLocks = new ConcurrentHashMap<>();

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    // ── 公共 API ──────────────────────────────────────────────────────────────

    /**
     * 完整创建知识库流程：
     * 1. 从项目数据构建知识库 MD 文件
     * 2. 在 Dify 创建 Dataset
     * 3. 上传 MD 文档到 Dataset
     * 4. 将 datasetId 保存到 projects.rag_dataset_id（项目级隔离）
     */
    public Map<String, Object> createKnowledgeBase(Long projectId, String projectName) {
        return createKnowledgeBaseInternal(projectId, projectName, NoopProgressListener.INSTANCE, false, null);
    }

    public Map<String, Object> rebuildKnowledgeBase(Long projectId, String projectName) {
        return rebuildKnowledgeBaseInternal(projectId, projectName, NoopProgressListener.INSTANCE, false);
    }

    public List<Map<String, Object>> getBuildHistory(Long projectId, int limit) {
        int safeLimit = Math.max(1, Math.min(100, limit));
        List<RagBuildHistory> rows = ragBuildHistoryRepository.findByProjectIdOrderByStartedAtDesc(
                projectId, org.springframework.data.domain.PageRequest.of(0, safeLimit));
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (RagBuildHistory row : rows) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("id", row.getId());
            m.put("projectId", row.getProjectId());
            m.put("projectName", row.getProjectName());
            m.put("actionType", row.getActionType());
            m.put("status", row.getStatus());
            m.put("startedAt", row.getStartedAt());
            m.put("finishedAt", row.getFinishedAt());
            m.put("durationMs", row.getDurationMs());
            m.put("datasetId", row.getDatasetId());
            m.put("docId", row.getDocId());
            m.put("roundsUsed", row.getRoundsUsed());
            m.put("sectionCoverage", row.getSectionCoverage());
            m.put("qualityStatus", row.getQualityStatus());
            m.put("workflowSyncSuccess", row.getWorkflowSyncSuccess());
            m.put("workflowSyncMessage", row.getWorkflowSyncMessage());
            m.put("errorCode", row.getErrorCode());
            m.put("errorMessage", row.getErrorMessage());
            m.put("progressLogJson", row.getProgressLogJson());
            m.put("resultJson", row.getResultJson());
            result.add(m);
        }
        return result;
    }

    public void createKnowledgeBaseStream(Long projectId, String projectName, SseEmitter emitter) {
        SseProgressListener baseListener = new SseProgressListener(emitter);
        BuildHistoryContext history = startBuildHistory(projectId, projectName, "create");
        ProgressListener listener = new HistoryProgressListener(baseListener, history);
        try {
            CreateOverrides overrides = consumePendingCreateConfig(projectId);
            Map<String, Object> result = createKnowledgeBaseInternal(projectId, projectName, listener, true, overrides);
            persistStepFailureCheckpoint(projectId, result);
            finishBuildHistorySuccess(history, result);
            emitFailureStateIfNeeded(listener, result);
            if (!listener.isCancelled() && !Boolean.TRUE.equals(result.get("recoverable"))) {
                listener.send("done", result);
            }
        } catch (Exception e) {
            finishBuildHistoryFailure(history, "BUILD_FAILED", e.getMessage(), null);
            if (!listener.isCancelled()) {
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "BUILD_FAILED");
                data.put("message", e.getMessage() != null ? e.getMessage() : "内部错误");
                listener.send("error", data);
            }
        } finally {
            try { emitter.complete(); } catch (Exception ignored) {}
        }
    }

    public void rebuildKnowledgeBaseStream(Long projectId, String projectName, SseEmitter emitter) {
        SseProgressListener baseListener = new SseProgressListener(emitter);
        BuildHistoryContext history = startBuildHistory(projectId, projectName, "rebuild");
        ProgressListener listener = new HistoryProgressListener(baseListener, history);
        try {
            Map<String, Object> result = rebuildKnowledgeBaseInternal(projectId, projectName, listener, true);
            persistStepFailureCheckpoint(projectId, result);
            finishBuildHistorySuccess(history, result);
            emitFailureStateIfNeeded(listener, result);
            if (!listener.isCancelled() && !Boolean.TRUE.equals(result.get("recoverable"))) {
                listener.send("done", result);
            }
        } catch (Exception e) {
            finishBuildHistoryFailure(history, "BUILD_FAILED", e.getMessage(), null);
            if (!listener.isCancelled()) {
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "BUILD_FAILED");
                data.put("message", e.getMessage() != null ? e.getMessage() : "内部错误");
                listener.send("error", data);
            }
        } finally {
            try { emitter.complete(); } catch (Exception ignored) {}
        }
    }

    private BuildHistoryContext startBuildHistory(Long projectId, String projectName, String actionType) {
        BuildHistoryContext ctx = new BuildHistoryContext();
        ctx.projectId = projectId;
        ctx.projectName = projectName == null ? "" : projectName;
        ctx.actionType = actionType;
        ctx.startedAtMs = System.currentTimeMillis();
        RagBuildHistory row = new RagBuildHistory();
        row.setProjectId(projectId);
        row.setProjectName(ctx.projectName);
        row.setActionType(actionType);
        row.setStatus("running");
        row.setStartedAt(new Date(ctx.startedAtMs));
        row.setDurationMs(0L);
        row.setProgressLogJson("[]");
        ctx.row = ragBuildHistoryRepository.save(row);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.RAG_BUILD_START, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .scene(AiAuditRuntimeCacheService.SCENE_RAG_BUILD)
                .detail("actionType", actionType)
                .detail("projectName", ctx.projectName)
                .detail("historyId", row.getId()));
        return ctx;
    }

    private void finishBuildHistorySuccess(BuildHistoryContext ctx, Map<String, Object> result) {
        if (ctx == null || ctx.row == null) return;
        try {
            RagBuildHistory row = ragBuildHistoryRepository.findById(ctx.row.getId()).orElse(ctx.row);
            boolean workflowSyncSuccess = true;
            String workflowSyncMessage = "";
            Object workflowSyncObj = result != null ? result.get("workflowSync") : null;
            if (workflowSyncObj instanceof Map) {
                Map<?, ?> workflowSync = (Map<?, ?>) workflowSyncObj;
                workflowSyncSuccess = Boolean.TRUE.equals(workflowSync.get("success"));
                Object msg = workflowSync.get("message");
                workflowSyncMessage = msg == null ? "" : String.valueOf(msg);
            }
            row.setStatus(workflowSyncSuccess ? "success" : "partial");
            row.setWorkflowSyncSuccess(workflowSyncSuccess);
            row.setWorkflowSyncMessage(workflowSyncMessage);
            applyResultToHistoryRow(row, result);
            row.setResultJson(result == null ? "{}" : JSON.toJSONString(result));
            row.setProgressLogJson(JSON.toJSONString(ctx.progressLogs));
            long finished = System.currentTimeMillis();
            row.setFinishedAt(new Date(finished));
            row.setDurationMs(finished - ctx.startedAtMs);
            ragBuildHistoryRepository.save(row);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.RAG_BUILD_COMPLETE,
                            workflowSyncSuccess ? AiAuditLogEventType.STATUS_SUCCESS : "partial")
                    .operator(LogUtils.resolveUsername())
                    .projectId(ctx.projectId)
                    .scene(AiAuditRuntimeCacheService.SCENE_RAG_BUILD)
                    .durationMs(row.getDurationMs())
                    .detail("actionType", ctx.actionType)
                    .detail("historyId", row.getId())
                    .detail("workflowSyncSuccess", workflowSyncSuccess)
                    .detail("workflowSyncMessage", workflowSyncMessage));
        } catch (Exception e) {
            log.warn("更新构建历史成功态失败: {}", e.getMessage());
        }
    }

    private void finishBuildHistoryFailure(BuildHistoryContext ctx, String errorCode, String errorMessage, Map<String, Object> partialResult) {
        if (ctx == null || ctx.row == null) return;
        try {
            RagBuildHistory row = ragBuildHistoryRepository.findById(ctx.row.getId()).orElse(ctx.row);
            row.setStatus("failed");
            row.setErrorCode(errorCode == null ? "BUILD_FAILED" : errorCode);
            row.setErrorMessage(errorMessage == null ? "" : errorMessage);
            applyResultToHistoryRow(row, partialResult);
            row.setResultJson(partialResult == null ? "{}" : JSON.toJSONString(partialResult));
            row.setProgressLogJson(JSON.toJSONString(ctx.progressLogs));
            long finished = System.currentTimeMillis();
            row.setFinishedAt(new Date(finished));
            row.setDurationMs(finished - ctx.startedAtMs);
            ragBuildHistoryRepository.save(row);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.RAG_BUILD_FAILED, AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .projectId(ctx.projectId)
                    .scene(AiAuditRuntimeCacheService.SCENE_RAG_BUILD)
                    .durationMs(row.getDurationMs())
                    .error(row.getErrorCode(), row.getErrorMessage())
                    .detail("actionType", ctx.actionType)
                    .detail("historyId", row.getId()));
        } catch (Exception e) {
            log.warn("更新构建历史失败态失败: {}", e.getMessage());
        }
    }

    private void applyResultToHistoryRow(RagBuildHistory row, Map<String, Object> result) {
        if (row == null || result == null) return;
        Object datasetId = result.get("datasetId");
        Object docId = result.get("documentId");
        Object roundsUsed = result.get("roundsUsed");
        Object sectionCoverage = result.get("sectionCoverage");
        Object qualityStatus = result.get("qualityStatus");
        row.setDatasetId(datasetId == null ? null : String.valueOf(datasetId));
        row.setDocId(docId == null ? null : String.valueOf(docId));
        row.setRoundsUsed(roundsUsed instanceof Number ? ((Number) roundsUsed).intValue() : null);
        row.setSectionCoverage(sectionCoverage instanceof Number ? ((Number) sectionCoverage).doubleValue() : null);
        row.setQualityStatus(qualityStatus == null ? null : String.valueOf(qualityStatus));
    }

    private Map<String, Object> createKnowledgeBaseInternal(Long projectId, String projectName,
                                                            ProgressListener progress, boolean streamMode,
                                                            CreateOverrides overrides) {
        return runWithRagProjectContext(projectId, () ->
                createKnowledgeBaseInternalScoped(projectId, projectName, progress, streamMode, overrides));
    }

    private Map<String, Object> createKnowledgeBaseInternalScoped(Long projectId, String projectName,
                                                                  ProgressListener progress, boolean streamMode,
                                                                  CreateOverrides overrides) {
        ConsoleAuth ca = getConsoleAuth(projectId);
        String baseUrl = getDifyBaseUrl();
        if (overrides != null) {
            log.info("创建知识库使用覆盖配置 projectId={} overrideTextLength={} processRuleKeys={}",
                    projectId, overrides.getText().length(), overrides.getProcessRule().keySet());
        }

        // State 1 已完成（MD 已写盘）→ 直接进入 State 2 上传，跳过 LLM 轮次
        if (isMdReady(projectId) && overrides == null) {
            log.info("检测到 MD_READY 标记，跳过 LLM 轮次，直接上传 projectId={}", projectId);
            progress.status("uploading", "MD 已就绪，直接上传到 Dify（跳过知识生成）");
            return uploadLocalMdToDifyInternal(projectId, projectName, ca, baseUrl, progress);
        }

        if (ca == null) {
            Map<String, Object> r = new HashMap<>();
            r.put("success", false);
            r.put("message", "Dify 控制台账号未配置或登录失败（Dify_Email / Dify_Password），无法创建知识库");
            return r;
        }

        progress.status("scan", "准备知识片段并构建基础文档");

        // 有有效断点时自动切换到续建模式，避免用户点"创建"意外丢失进度
        RagCheckpoint existingCp = loadCheckpoint(projectId);
        if (existingCp != null && !existingCp.completedRounds.isEmpty()) {
            int resumeRound = existingCp.completedRounds.size() + 1;
            log.info("createKnowledgeBaseInternal 检测到断点，自动续建 projectId={} resumeFrom=第{}轮",
                    projectId, resumeRound);
            progress.status("resume", "检测到未完成的断点，自动从第 " + resumeRound + " 轮继续构建");
        }
        BuildResult buildResult = buildKnowledgeBaseMd(projectId, projectName, progress, streamMode, existingCp);
        if (buildResult.isRecoverableError()) {
            Map<String, Object> r = new HashMap<>();
            r.put("success", false);
            r.put("recoverable", true);
            return r;
        }
        Path mdFile = buildResult.getMdFile();
        String mdContent = buildResult.getMdContent();

        String datasetName = buildDatasetNameFromMdFile(projectId);
        Map<String, Object> datasetBody = new HashMap<>();
        datasetBody.put("name", datasetName);
        datasetBody.put("permission", "only_me");
        datasetBody.put("indexing_technique", overrides != null ? overrides.getIndexingTechnique() : "high_quality");
        injectEmbeddingModel(datasetBody, overrides);

        Map<String, Object> result = new HashMap<>();
        DatasetResolution datasetResolution = resolveProjectDatasetId(projectId, baseUrl, ca, datasetBody, progress);
        if (!datasetResolution.success) {
            result.put("success", false);
            String difyErr = datasetResolution.errorMessage == null ? "" : datasetResolution.errorMessage;
            result.put("message", "Dify Dataset 不可用"
                    + (difyErr.isEmpty() ? "，请检查控制台账号配置" : "：" + difyErr));
            return result;
        }
        String datasetId = datasetResolution.datasetId;
        if (datasetResolution.reused) {
            progress.status("uploading", "复用本项目已有知识库（" + datasetResolution.sourceLabel() + "）");
        }
        result.put("datasetReused", datasetResolution.reused);
        result.put("datasetResolveSource", datasetResolution.source);

        progress.status("uploading", "上传知识库 Markdown 文档");
        String docId = null;
        if (mdContent != null && !mdContent.isEmpty()) {
            String uploadText = overrides != null && overrides.hasText() ? overrides.getText() : mdContent;
            Map<String, Object> processRule = overrides != null ? overrides.getProcessRule() : null;
            UploadDocumentResult uploadResult = uploadTextDocument(baseUrl, ca, datasetId,
                    "kb-" + projectId + ".md", uploadText,
                    overrides != null ? overrides.getIndexingTechnique() : "high_quality",
                    processRule, overrides, progress);
            docId = uploadResult.docId;
            if (docId != null) {
                saveProjectDocId(projectId, docId);
            } else if (uploadResult.errorMessage != null && !uploadResult.errorMessage.isEmpty()) {
                result.put("success", false);
                result.put("errorCode", uploadResult.errorCode == null || uploadResult.errorCode.isEmpty() ? "UPLOAD_MD_FAILED" : uploadResult.errorCode);
                result.put("phase", "uploading");
                result.put("message", uploadResult.errorMessage);
                return result;
            }
        }

        saveProjectSectionMeta(projectId, buildResult.getSectionStatesJson());
        if (docId != null) clearMdReady(projectId); // Dify 上传成功 → 清除 MD Ready 标记
        result.put("success", true);
        result.put("datasetId", datasetId);
        result.put("name", datasetName);
        result.put("documentId", docId);
        result.put("documentUploaded", docId != null);
        result.put("mdFile", mdFile != null ? mdFile.toString() : null);
        result.put("roundsUsed", buildResult.getIterationRounds());
        result.put("sectionCoverage", buildResult.getSectionCoverage());
        result.put("totalSections", buildResult.getTotalSections());
        result.put("convergedSections", buildResult.getConvergedSections());
        result.put("iterationRounds", buildResult.getIterationRounds());
        result.put("sectionStates", buildResult.getSectionStatesJson());
        result.put("qualityStatus", buildResult.getQualityStatus());
        result.put("validationIssues", buildResult.getValidationIssues());
        result.put("usedCreateOverrides", overrides != null);
        if (datasetId != null && !datasetId.isEmpty()) {
            Map<String, Object> workflowSync = applyWorkflowSyncAfterKbUpdate(
                    projectId, datasetId, progress, result, "知识库已上传，正在将知识库同步到 Dify 工作流");
            mergeWorkflowSyncIntoOverallSuccess(result, workflowSync, docId != null && !docId.isEmpty());
        } else {
            result.put("workflowSync", Collections.singletonMap("attempted", false));
        }
        return result;
    }

    private Map<String, Object> rebuildKnowledgeBaseInternal(Long projectId, String projectName,
                                                             ProgressListener progress, boolean streamMode) {
        return runWithRagProjectContext(projectId, () ->
                rebuildKnowledgeBaseInternalScoped(projectId, projectName, progress, streamMode));
    }

    private Map<String, Object> rebuildKnowledgeBaseInternalScoped(Long projectId, String projectName,
                                                                   ProgressListener progress, boolean streamMode) {
        ConsoleAuth ca = getConsoleAuth(projectId);
        String baseUrl = getDifyBaseUrl();
        Map<String, Object> result = new HashMap<>();
        if (ca == null) {
            result.put("success", false);
            result.put("message", "Dify 控制台账号未配置或登录失败，无法重建知识库");
            return result;
        }

        String datasetName = buildDatasetNameFromMdFile(projectId);
        Map<String, Object> datasetBody = new HashMap<>();
        datasetBody.put("name", datasetName);
        datasetBody.put("permission", "only_me");
        datasetBody.put("indexing_technique", "high_quality");
        CreateOverrides rebuildOverrides = loadPersistedCreateConfig(projectId);
        injectEmbeddingModel(datasetBody, rebuildOverrides);

        String storedDatasetId = getDatasetIdForProject(projectId);
        if (storedDatasetId == null) {
            result.put("success", false);
            result.put("message", "未找到现有知识库，请先创建");
            return result;
        }
        DatasetResolution datasetResolution = resolveProjectDatasetId(projectId, baseUrl, ca, datasetBody, progress);
        if (!datasetResolution.success) {
            result.put("success", false);
            result.put("message", "项目知识库不可用，请先创建或检查 Dify 配置");
            return result;
        }
        String datasetId = datasetResolution.datasetId;
        result.put("datasetReused", datasetResolution.reused);
        result.put("datasetResolveSource", datasetResolution.source);

        // MD_READY 时跳过 LLM，直接更新 Dify 文档
        if (isMdReady(projectId)) {
            log.info("检测到 MD_READY 标记，跳过 LLM 轮次，直接重建上传 projectId={}", projectId);
            progress.status("uploading", "MD 已就绪，直接更新 Dify 文档（跳过知识生成）");
            return uploadLocalMdToDifyInternal(projectId, projectName, ca, baseUrl, progress);
        }

        progress.status("uploading", "清理旧文档");
        String oldDocId = getProjectDocId(projectId);
        if (oldDocId != null) {
            deleteCa(baseUrl + "/console/api/datasets/" + datasetId + "/documents/" + oldDocId, ca);
            clearProjectDocId(projectId);
        }

        progress.status("scan", "准备知识片段并构建基础文档");
        BuildResult buildResult = buildKnowledgeBaseMd(projectId, projectName, progress, streamMode);
        if (buildResult.isRecoverableError()) {
            Map<String, Object> r = new HashMap<>();
            r.put("success", false);
            r.put("recoverable", true);
            return r;
        }
        Path mdFile = buildResult.getMdFile();
        String mdContent = buildResult.getMdContent();

        progress.status("uploading", "上传重建后的知识库文档");
        String docId = null;
        if (mdContent != null && !mdContent.isEmpty()) {
            UploadDocumentResult uploadResult = uploadTextDocument(baseUrl, ca, datasetId, "kb-" + projectId + ".md", mdContent,
                    "high_quality", null, rebuildOverrides, progress);
            docId = uploadResult.docId;
            if (docId != null) {
                saveProjectDocId(projectId, docId);
            } else if (uploadResult.errorMessage != null && !uploadResult.errorMessage.isEmpty()) {
                result.put("success", false);
                result.put("errorCode", uploadResult.errorCode == null || uploadResult.errorCode.isEmpty() ? "UPLOAD_MD_FAILED" : uploadResult.errorCode);
                result.put("phase", "uploading");
                result.put("message", uploadResult.errorMessage);
                return result;
            }
        }

        saveProjectSectionMeta(projectId, buildResult.getSectionStatesJson());
        if (docId != null) clearMdReady(projectId);
        result.put("success", docId != null);
        result.put("datasetId", datasetId);
        result.put("documentId", docId);
        result.put("mdFile", mdFile != null ? mdFile.toString() : null);
        result.put("roundsUsed", buildResult.getIterationRounds());
        result.put("sectionCoverage", buildResult.getSectionCoverage());
        result.put("totalSections", buildResult.getTotalSections());
        result.put("convergedSections", buildResult.getConvergedSections());
        result.put("iterationRounds", buildResult.getIterationRounds());
        result.put("sectionStates", buildResult.getSectionStatesJson());
        result.put("qualityStatus", buildResult.getQualityStatus());
        result.put("validationIssues", buildResult.getValidationIssues());
        if (datasetId != null && !datasetId.isEmpty()) {
            boolean documentUploaded = docId != null && !docId.isEmpty();
            Map<String, Object> workflowSync = applyWorkflowSyncAfterKbUpdate(
                    projectId, datasetId, progress, result,
                    "知识库已重建，正在将新知识库同步到 Dify 工作流");
            mergeWorkflowSyncIntoOverallSuccess(result, workflowSync, documentUploaded);
        } else {
            result.put("workflowSync", Collections.singletonMap("attempted", false));
        }
        return result;
    }

    private Long resolveSystemId(Long projectId) {
        if (projectId == null) return null;
        try {
            Optional<Project> opt = projectRepository.findById(projectId);
            if (!opt.isPresent()) return null;
            return opt.get().getSystemId();
        } catch (Exception e) {
            log.warn("读取项目 systemId 失败 projectId={} err={}", projectId, e.getMessage());
            return null;
        }
    }

    /**
     * 将当前项目的 Dify 知识库 datasetId 写入 DSL（knowledge-retrieval）并导入/发布到对应系统级 Dify 应用。
     * 供手动补偿或联调验证；正常流程在创建/重建知识库上传成功后也会触发。
     */
    public Map<String, Object> syncKnowledgeWorkflowDsl(Long projectId) {
        Map<String, Object> r = new LinkedHashMap<>();
        if (projectId == null) {
            r.put("success", false);
            r.put("message", "projectId 不能为空");
            return r;
        }
        Long systemId = resolveSystemId(projectId);
        if (systemId == null) {
            Map<String, Object> fail = failedWorkflowSync("缺少系统ID，无法执行系统级工作流隔离同步");
            r.putAll(fail);
            return r;
        }
        String datasetId = getDatasetIdForProject(projectId);
        if (datasetId == null || datasetId.trim().isEmpty()) {
            return difyWorkflowSyncService.syncProjectBareDsl(projectId, systemId);
        }
        return difyWorkflowSyncService.syncProjectDatasetDsl(projectId, systemId, datasetId.trim());
    }

    private Map<String, Object> failedWorkflowSync(String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("attempted", true);
        m.put("success", false);
        m.put("message", message);
        return m;
    }

    /**
     * 将当前项目的知识库 datasetId 写入 Dify 工作流 knowledge-retrieval 节点并发布应用。
     */
    private Map<String, Object> applyWorkflowSyncAfterKbUpdate(Long projectId, String datasetId,
                                                               ProgressListener progress,
                                                               Map<String, Object> result,
                                                               String progressMessage) {
        if (progress != null && progressMessage != null && !progressMessage.isEmpty()) {
            progress.status("workflow_sync", progressMessage);
        }
        Long systemId = resolveSystemId(projectId);
        Map<String, Object> workflowSync = systemId == null
                ? failedWorkflowSync("缺少系统ID，无法将知识库同步到 Dify 工作流")
                : difyWorkflowSyncService.syncProjectDatasetDsl(projectId, systemId, datasetId.trim());
        if (result != null) {
            result.put("workflowSync", workflowSync);
            result.put("workflowDatasetId", datasetId);
        }
        notifyWorkflowSyncStatus(progress, workflowSync);
        log.info("重建/创建后工作流同步 projectId={} datasetId={} success={}",
                projectId, datasetId, workflowSync.get("success"));
        return workflowSync;
    }

    /** 文档已上传时，工作流同步失败则整体标记失败 */
    private void mergeWorkflowSyncIntoOverallSuccess(Map<String, Object> result,
                                                     Map<String, Object> workflowSync,
                                                     boolean requireWorkflowSuccess) {
        if (result == null || !requireWorkflowSuccess) {
            return;
        }
        if (Boolean.TRUE.equals(workflowSync.get("success"))) {
            return;
        }
        result.put("success", false);
        result.put("errorCode", ERROR_WORKFLOW_DSL_SYNC_FAILED);
        result.put("phase", "workflow_sync");
        result.put("message", String.valueOf(workflowSync.getOrDefault("message", "工作流知识库同步失败")));
    }

    private void notifyWorkflowSyncStatus(ProgressListener progress, Map<String, Object> workflowSync) {
        if (progress == null) return;
        if (workflowSync == null) {
            progress.status("workflow_sync", "Dify 工作流同步结果为空");
            Map<String, Object> error = new LinkedHashMap<String, Object>();
            error.put("phase", "workflow_sync");
            error.put("errorCode", "WORKFLOW_DSL_SYNC_FAILED");
            error.put("message", "Dify 工作流同步结果为空");
            progress.send("error", error);
            return;
        }
        boolean success = Boolean.TRUE.equals(workflowSync.get("success"));
        if (success) {
            progress.status("workflow_sync", "Dify 工作流同步成功");
            return;
        }
        String message = String.valueOf(workflowSync.getOrDefault("message", "Dify 工作流同步失败"));
        progress.status("workflow_sync", message);
        Map<String, Object> error = new LinkedHashMap<String, Object>();
        error.put("phase", "workflow_sync");
        error.put("errorCode", "WORKFLOW_DSL_SYNC_FAILED");
        error.put("message", message);
        progress.send("error", error);
    }

    private void emitFailureStateIfNeeded(ProgressListener progress, Map<String, Object> result) {
        if (progress == null || result == null) return;
        if (Boolean.TRUE.equals(result.get("success"))) return;
        String errorCode = String.valueOf(result.getOrDefault("errorCode", "RAG_BUILD_FAILED"));
        String message = String.valueOf(result.getOrDefault("message", "RAG 流程失败"));
        String phase = String.valueOf(result.getOrDefault("phase", "error"));
        Map<String, Object> error = new LinkedHashMap<String, Object>();
        error.put("phase", phase);
        error.put("errorCode", errorCode);
        error.put("message", message);
        progress.send("error", error);
    }

    private void persistStepFailureCheckpoint(Long projectId, Map<String, Object> result) {
        if (projectId == null || result == null) return;
        if (Boolean.TRUE.equals(result.get("success"))) {
            Object wf = result.get("workflowSync");
            if (!(wf instanceof Map)) {
                clearCheckpoint(projectId);
                return;
            }
            Map<?, ?> workflowSync = (Map<?, ?>) wf;
            if (Boolean.TRUE.equals(workflowSync.get("success"))) {
                clearCheckpoint(projectId);
                return;
            }
            saveStepFailureCheckpoint(projectId, ERROR_WORKFLOW_DSL_SYNC_FAILED);
            return;
        }
        String errorCode = String.valueOf(result.getOrDefault("errorCode", ""));
        if (errorCode == null || errorCode.trim().isEmpty() || "null".equalsIgnoreCase(errorCode)) return;
        saveStepFailureCheckpoint(projectId, errorCode);
    }

    private void saveStepFailureCheckpoint(Long projectId, String errorCode) {
        if (projectId == null || errorCode == null || errorCode.trim().isEmpty()) return;
        RagCheckpoint cp = loadCheckpoint(projectId);
        if (cp == null) cp = new RagCheckpoint();
        cp.errorCode = errorCode.trim();
        cp.timestamp = System.currentTimeMillis();
        saveCheckpoint(projectId, cp);
    }

    private boolean isStepRetryError(String errorCode) {
        return ERROR_UPLOAD_MD_FAILED.equals(errorCode)
                || ERROR_KB_INIT_FAILED.equals(errorCode)
                || ERROR_WORKFLOW_DSL_SYNC_FAILED.equals(errorCode);
    }

    public Map<String, Object> deleteKnowledgeBase(Long projectId) {
        ConsoleAuth ca = getConsoleAuth(projectId);
        String baseUrl = getDifyBaseUrl();
        String datasetId = getDatasetIdForProject(projectId);

        Map<String, Object> result = new HashMap<>();
        if (datasetId == null) {
            result.put("success", false);
            result.put("message", "未找到该项目的知识库ID");
            deleteLocalKnowledgeBaseMd(projectId);
            return result;
        }
        if (ca == null) {
            result.put("success", false);
            result.put("message", "Dify 控制台账号未配置或登录失败，无法删除知识库");
            deleteLocalKnowledgeBaseMd(projectId);
            return result;
        }

        boolean ok = deleteCa(baseUrl + "/console/api/datasets/" + datasetId, ca);
        if (ok) {
            deleteDatasetIdForProject(projectId, datasetId);
            clearProjectDocId(projectId);
            clearProjectSectionMeta(projectId);
            deleteLocalKnowledgeBaseMd(projectId);
        }
        result.put("success", ok);
        result.put("datasetId", datasetId);
        return result;
    }

    /**
     * 删除项目时清理知识库、Dify 工作流应用、RAG 相关库表与本地 MD（尽力而为，不阻断删项目）。
     */
    public void purgeProjectKnowledgeResources(Long projectId) {
        if (projectId == null) {
            return;
        }
        try {
            deleteKnowledgeBase(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 删除 Dify 知识库失败 projectId={}: {}", projectId, e.getMessage());
            deleteLocalKnowledgeBaseMd(projectId);
        }
        try {
            deleteDifyWorkflowApp(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 删除 Dify 工作流应用失败 projectId={}: {}", projectId, e.getMessage());
        }
        try {
            clearCheckpoint(projectId);
            clearLegacyProjectEnvKeys(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 清理断点/遗留环境变量失败 projectId={}: {}", projectId, e.getMessage());
        }
        try {
            ragBuildHistoryRepository.deleteByProjectId(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 删除构建历史失败 projectId={}: {}", projectId, e.getMessage());
        }
        try {
            ragKbCreateConfigRepository.deleteByProjectId(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 删除知识库创建配置失败 projectId={}: {}", projectId, e.getMessage());
        }
        deleteLocalKnowledgeBaseMd(projectId);
        deleteProjectDslFile(projectId);
        log.info("[RAG] purged project knowledge resources projectId={}", projectId);
    }

    private void deleteLocalKnowledgeBaseMd(Long projectId) {
        Path mdFile = Paths.get(uploadFilePath, "kb", "kb-" + projectId + ".md");
        FileSystemUtils.deleteRecursively(mdFile);
    }

    private void deleteDifyWorkflowApp(Long projectId) {
        String appId = getProjectDslAppId(projectId);
        if (appId == null || appId.trim().isEmpty()) {
            return;
        }
        ConsoleAuth ca = getConsoleAuth(projectId);
        if (ca == null) {
            log.warn("[RAG] 无 Dify 控制台登录态，跳过删除工作流应用 projectId={} appId={}", projectId, appId);
            return;
        }
        String baseUrl = getDifyBaseUrl();
        boolean ok = deleteCa(baseUrl + "/console/api/apps/" + appId.trim(), ca);
        if (ok) {
            log.info("[RAG] 已删除 Dify 工作流应用 projectId={} appId={}", projectId, appId);
            try {
                Project p = projectRepository.findById(projectId).orElse(null);
                if (p != null) {
                    p.setDifyDslAppId(null);
                    p.setDifyApiKey(null);
                    projectRepository.save(p);
                }
            } catch (Exception e) {
                log.warn("[RAG] 清理项目 Dify AppId/API Key 失败 projectId={}: {}", projectId, e.getMessage());
            }
        } else {
            log.warn("[RAG] Dify 工作流应用删除未成功 projectId={} appId={}", projectId, appId);
        }
        deleteEnvVariable("DIFY_DSL_APP_ID_PROJECT_" + projectId);
    }

    private void clearLegacyProjectEnvKeys(Long projectId) {
        if (projectId == null) {
            return;
        }
        deleteEnvVariable(LEGACY_CHECKPOINT_KEY_PREFIX + projectId);
        deleteEnvVariable("DIFY_DOC_ID_" + projectId);
        deleteEnvVariable(SECTION_META_PREFIX + projectId);
        deleteEnvVariable(KB_MD_READY_PREFIX + projectId);
        deleteEnvVariable("DIFY_DSL_APP_ID_PROJECT_" + projectId);
    }

    private void deleteProjectDslFile(Long projectId) {
        if (projectId == null) {
            return;
        }
        try {
            Path dslPath = DifyDslPaths.projectDslPath(projectId);
            FileSystemUtils.deleteRecursively(dslPath);
            // 兼容历史：曾误写在 resources 下的副本
            Path legacy = RepoRootResolver.resolveRepoRoot()
                    .resolve("backend")
                    .resolve("src")
                    .resolve("main")
                    .resolve("resources")
                    .resolve("AI代码审计应用.project-" + projectId + ".yml");
            FileSystemUtils.deleteRecursively(legacy);
        } catch (Exception e) {
            log.warn("[RAG] 删除项目 DSL 文件失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    public Map<String, Object> getKnowledgeBaseStatus(Long projectId) {
        String baseUrl = getDifyBaseUrl();
        String datasetId = getDatasetIdForProject(projectId);

        Map<String, Object> result = new HashMap<>();
        result.put("exists", datasetId != null);
        result.put("datasetId", datasetId);
        if (projectId != null && projectId > 0) {
            try {
                Project p = projectRepository.findById(projectId).orElse(null);
                String workflowKey = p != null && p.getDifyApiKey() != null ? p.getDifyApiKey().trim() : "";
                String workflowAppId = p != null && p.getDifyDslAppId() != null ? p.getDifyDslAppId().trim() : "";
                result.put("workflowApiKeyConfigured", !workflowKey.isEmpty());
                result.put("workflowAppId", workflowAppId.isEmpty() ? null : workflowAppId);
            } catch (Exception e) {
                log.warn("读取项目工作流配置失败 projectId={}: {}", projectId, e.getMessage());
                result.put("workflowApiKeyConfigured", false);
            }
        }

        ConsoleAuth ca = getConsoleAuth(projectId);
        if (datasetId != null && ca != null && !isDatasetAccessible(baseUrl, ca, datasetId)) {
            log.warn("项目绑定的知识库在 Dify 不存在，尝试按名称找回 projectId={} datasetId={}", projectId, datasetId);
            String byName = findBestDatasetIdForProject(baseUrl, ca, projectId, datasetId);
            if (byName != null) {
                saveDatasetIdForProject(projectId, byName);
                datasetId = byName;
                result.put("datasetId", datasetId);
                result.put("datasetRepaired", true);
            } else {
                deleteDatasetIdForProject(projectId, datasetId);
                datasetId = null;
                result.put("exists", false);
                result.put("datasetId", null);
            }
        }

        if (datasetId == null && ca != null && projectId != null) {
            String byName = findBestDatasetIdForProject(baseUrl, ca, projectId, null);
            if (byName != null) {
                saveDatasetIdForProject(projectId, byName);
                datasetId = byName;
                result.put("exists", true);
                result.put("datasetId", datasetId);
                result.put("datasetRepaired", true);
            }
        }

        if (ca != null && projectId != null) {
            int duplicateCount = countDatasetsByExactName(baseUrl, ca, buildDatasetNameFromMdFile(projectId));
            if (duplicateCount > 1) {
                result.put("datasetDuplicateCount", duplicateCount);
            }
        }

        if (datasetId == null) return result;

        JSONObject detail = ca != null
                ? getCa(baseUrl + "/console/api/datasets/" + datasetId, ca)
                : null;
        if (detail != null) {
            result.put("exists", true);
            result.put("name", detail.getString("name"));
            result.put("documentCount", detail.getIntValue("document_count"));
            result.put("wordCount", detail.getIntValue("word_count"));
            result.put("updatedAt", detail.getString("updated_at"));
        }

        // 判断本地 MD 文件是否存在，以及 MD Ready 标记
        Path mdFile = Paths.get(uploadFilePath, "kb", "kb-" + projectId + ".md");
        boolean mdFileExists = mdFile.toFile().exists();
        result.put("mdFileExists", mdFileExists);
        result.put("mdFilePath", mdFile.toString());
        result.put("mdReady", isMdReady(projectId)); // MD 已生成、可直接上传 Dify
        String sectionMeta = getProjectSectionMeta(projectId);
        if (sectionMeta != null && !sectionMeta.isEmpty()) {
            try {
                JSONObject metaObj = JSON.parseObject(sectionMeta);
                result.put("sectionStates", metaObj);
                result.put("sectionCoverage", metaObj.getDoubleValue("sectionCoverage"));
                result.put("totalSections", metaObj.getIntValue("totalSections"));
                result.put("convergedSections", metaObj.getIntValue("convergedSections"));
                result.put("iterationRounds", metaObj.getIntValue("iterationRounds"));
            } catch (Exception e) {
                log.warn("解析章节元数据失败: {}", e.getMessage());
            }
        }

        return result;
    }

    // ── MD 构建 ───────────────────────────────────────────────────────────────

    private BuildResult buildKnowledgeBaseMd(Long projectId, String projectName,
                                             ProgressListener progress, boolean streamMode) {
        return buildKnowledgeBaseMd(projectId, projectName, progress, streamMode, null);
    }

    private BuildResult buildKnowledgeBaseMd(Long projectId, String projectName,
                                             ProgressListener progress, boolean streamMode,
                                             RagCheckpoint resumeCheckpoint) {
        try {
            // 获取项目版本和上传的归档文件路径
            String version = null;
            Path archivePath = null;
            try {
                ProjectConfig cfg = projectConfigService.getProjectConfigEntityByProjectId(projectId);
                if (cfg != null) {
                    version = cfg.getVersion();
                    if (cfg.getFileUuid() != null && !cfg.getFileUuid().isEmpty()) {
                        archivePath = Paths.get(uploadFilePath, cfg.getFileUuid());
                        if (!archivePath.toFile().exists()) {
                            log.warn("归档文件不存在: {}", archivePath);
                            archivePath = null;
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("获取项目配置失败 projectId={}: {}", projectId, e.getMessage());
            }

            List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets = collectSourceSnippets(projectId, archivePath);
            List<KnowledgeBaseMdBuilder.Snippet> docSnippets = collectDocSnippets(archivePath);
            List<KnowledgeBaseMdBuilder.Snippet> configSnippets = collectConfigSnippets(archivePath);
            progress.progress(20, 0, 0, "片段抽取完成");

            Path outputDir = Paths.get(uploadFilePath, "kb");
            Path mdFile = mdBuilder.build(projectId, projectName, version, archivePath,
                    sourceSnippets, docSnippets, configSnippets, outputDir);
            if (mdFile == null) {
                return BuildResult.failed();
            }

            String seedMd = new String(Files.readAllBytes(mdFile), StandardCharsets.UTF_8);
            boolean semanticMode = getBooleanEnv("RAG_SEMANTIC_ROUND_MODE_ENABLED", true);
            boolean readWriteMode = getBooleanEnv("RAG_READ_WRITE_MODE_ENABLED", true);
            IterativeResult iterative;
            if (semanticMode) {
                progress.status("reading", resumeCheckpoint != null
                        ? "从第 " + (resumeCheckpoint.failedAtRound + 1) + " 轮继续构建"
                        : "语义轮次：5轮定向分析逐步理解系统");
                iterative = runSemanticRoundEnhancement(
                        projectId, projectName, version, archivePath,
                        seedMd, sourceSnippets, docSnippets, configSnippets, progress, streamMode,
                        resumeCheckpoint
                );
            } else if (readWriteMode) {
                progress.status("reading", "读取状态：向AI提供清单并按需回填文件");
                iterative = runReadWriteEnhancement(
                        projectId, projectName, version, archivePath,
                        seedMd, sourceSnippets, docSnippets, configSnippets, progress, streamMode
                );
            } else {
                progress.status("iterating", "开始章节补全与收敛");
                iterative = runIterativeEnhancement(
                        seedMd, sourceSnippets, docSnippets, configSnippets, progress, streamMode
                );
            }
            progress.status("merging", "合并并落盘最终知识库");
            String finalMd = iterative.mdContent == null || iterative.mdContent.isEmpty() ? seedMd : iterative.mdContent;
            Files.write(mdFile, finalMd.getBytes(StandardCharsets.UTF_8));
            // MD 写盘成功 → 设置 State 1 完成标记，后续若 Dify 上传失败可直接重试上传
            setMdReady(projectId);

            BuildResult buildResult = BuildResult.success(mdFile, finalMd);
            buildResult.sectionCoverage = iterative.sectionCoverage;
            buildResult.totalSections = iterative.totalSections;
            buildResult.convergedSections = iterative.convergedSections;
            buildResult.iterationRounds = iterative.iterationRounds;
            buildResult.sectionStatesJson = iterative.sectionStatesJson;
            buildResult.qualityStatus = iterative.qualityStatus;
            buildResult.validationIssues = iterative.validationIssues;
            return buildResult;
        } catch (RecoverableRagException e) {
            // 已由 runSemanticRoundEnhancement 发送 error SSE 并保存检查点
            log.warn("可恢复错误导致构建终止 projectId={}: {}", projectId, e.errorType);
            return BuildResult.recoverableFailure();
        } catch (Exception e) {
            log.error("构建知识库 MD 失败 projectId={}: {}", projectId, e.getMessage(), e);
            return BuildResult.failed();
        }
    }

    private <T> T runWithRagProjectContext(Long projectId, java.util.function.Supplier<T> action) {
        if (projectId == null || projectId <= 0) {
            return action.get();
        }
        ragProjectContext.set(projectId);
        long systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
        aiChatSessionService.archiveLegacyScenesForProject(projectId, "rag_build");
        AiChatSession session = aiChatSessionService.resolveOrCreate(
                null, systemId, projectId, AiAuditRuntimeCacheService.SCENE_RAG_BUILD);
        ragChatSession.set(session);
        try {
            return action.get();
        } finally {
            ragChatSession.remove();
            ragProjectContext.remove();
        }
    }

    /** Dify API user 字段：与漏洞轮询一致，按项目隔离为 project-{id} */
    private static String difyUserForProject(Long projectId) {
        return projectId != null && projectId > 0 ? "project-" + projectId : "kb-builder";
    }

    private String resolveDifyUserId() {
        AiChatSession session = ragChatSession.get();
        if (session != null && session.getUserId() != null && !session.getUserId().isEmpty()) {
            return session.getUserId();
        }
        return difyUserForProject(ragProjectContext.get());
    }

    private void initBuildSessionConversation(BuildSessionContext ctx) {
        AiChatSession session = ragChatSession.get();
        if (session == null) {
            return;
        }
        String convId = aiChatSessionService.resolveConversationId(session, null);
        if (convId != null && !convId.isEmpty()) {
            ctx.setConversationId(convId);
        }
    }

    private void syncBuildConversationId(BuildSessionContext ctx, String conversationId) {
        if (conversationId == null || conversationId.isEmpty()) {
            return;
        }
        ctx.setConversationId(conversationId);
        AiChatSession session = ragChatSession.get();
        if (session != null) {
            aiChatSessionService.persistConversationId(session, conversationId);
        }
    }

    private String resolveEffectiveConversationId(String explicitConversationId) {
        if (explicitConversationId != null && !explicitConversationId.isEmpty()) {
            return explicitConversationId;
        }
        AiChatSession session = ragChatSession.get();
        if (session == null) {
            return null;
        }
        return aiChatSessionService.resolveConversationId(session, null);
    }

    private void persistReturnedConversationId(String conversationId) {
        if (conversationId == null || conversationId.isEmpty()) {
            return;
        }
        AiChatSession session = ragChatSession.get();
        if (session != null) {
            aiChatSessionService.persistConversationId(session, conversationId);
        }
    }

    private List<KnowledgeBaseMdBuilder.Snippet> collectSourceSnippets(Long projectId, Path archivePath) {
        List<KnowledgeBaseMdBuilder.Snippet> snippets = new ArrayList<>();
        collectSnippetsFromArchive(archivePath, snippets, new String[]{".java", ".ts", ".tsx", ".js", ".jsx"}, "src:");
        return limitSnippets(snippets, MAX_TEXT_SNIPPETS);
    }

    private List<KnowledgeBaseMdBuilder.Snippet> collectDocSnippets(Path archivePath) {
        List<KnowledgeBaseMdBuilder.Snippet> snippets = new ArrayList<>();
        collectSnippetsFromArchive(archivePath, snippets, new String[]{".md", ".txt", ".adoc"}, "doc:");
        return limitSnippets(snippets, MAX_TEXT_SNIPPETS / 2);
    }

    private List<KnowledgeBaseMdBuilder.Snippet> collectConfigSnippets(Path archivePath) {
        List<KnowledgeBaseMdBuilder.Snippet> snippets = new ArrayList<>();
        collectSnippetsFromArchive(archivePath, snippets,
                new String[]{".yml", ".yaml", ".properties", ".xml", ".json"}, "cfg:");
        return limitSnippets(snippets, MAX_TEXT_SNIPPETS / 2);
    }

    private void collectSnippetsFromArchive(Path archivePath, List<KnowledgeBaseMdBuilder.Snippet> out,
                                            String[] suffixes, String tagPrefix) {
        if (archivePath == null || !archivePath.toFile().exists()) return;
        try (ZipFile zipFile = new ZipFile(archivePath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements() && out.size() < MAX_TEXT_SNIPPETS * 2) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                if (RagArchivePathFilter.isBlacklisted(name)) continue;
                if (!matchesAnySuffix(name, suffixes)) continue;
                try (InputStream is = zipFile.getInputStream(entry)) {
                    String content = readTextSnippet(is, 2500);
                    if (!content.trim().isEmpty()) {
                        out.add(new KnowledgeBaseMdBuilder.Snippet(tagPrefix + name, content));
                    }
                } catch (Exception e) {
                    log.debug("读取知识片段失败 {}: {}", name, e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("读取归档片段失败: {}", e.getMessage());
        }
    }

    private boolean matchesAnySuffix(String name, String[] suffixes) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (int i = 0; i < suffixes.length; i++) {
            if (lower.endsWith(suffixes[i])) return true;
        }
        return false;
    }

    private String readTextSnippet(InputStream is, int maxChars) throws IOException {
        try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[2048];
            int n;
            while ((n = reader.read(buf)) != -1) {
                sb.append(buf, 0, n);
                if (sb.length() >= maxChars) {
                    return sb.substring(0, maxChars);
                }
            }
            return sb.toString();
        }
    }

    private List<KnowledgeBaseMdBuilder.Snippet> limitSnippets(List<KnowledgeBaseMdBuilder.Snippet> snippets, int limit) {
        if (snippets == null || snippets.isEmpty()) return Collections.emptyList();
        if (snippets.size() <= limit) return snippets;
        return new ArrayList<>(snippets.subList(0, limit));
    }

    private IterativeResult runIterativeEnhancement(String seedMd,
                                                    List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
                                                    List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
                                                    List<KnowledgeBaseMdBuilder.Snippet> configSnippets,
                                                    ProgressListener progress,
                                                    boolean streamMode) {
        IterativeResult result = new IterativeResult();
        String md = seedMd == null ? "" : seedMd;
        int converged = 0;
        int rounds = 0;
        Map<String, Object> sectionStats = new LinkedHashMap<>();

        for (int i = 0; i < KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size(); i++) {
            if (progress.isCancelled()) break;
            String section = KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.get(i);
            String sectionContent = extractSection(md, section);
            int stableRounds = 0;
            boolean sectionConverged = false;
            double confidence = 0.0d;
            String lastGenerated = sectionContent;
            int lastNewFacts = 0;

            for (int round = 1; round <= MAX_ROUNDS_PER_SECTION; round++) {
                if (progress.isCancelled()) break;
                rounds++;
                progress.progress(
                        20 + (int) (((double) i / (double) Math.max(1, KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size())) * 70.0d),
                        i + 1,
                        round,
                        "章节补全中"
                );
                String question = buildSectionQuestion(section, sectionContent, sourceSnippets, docSnippets, configSnippets);
                Map<String, Object> promptPayload = new LinkedHashMap<>();
                promptPayload.put("section", section);
                promptPayload.put("sectionIndex", i + 1);
                promptPayload.put("round", round);
                promptPayload.put("prompt", question);
                progress.send("section_prompt", promptPayload);
                String generated = askDifyForSection(question, section, round, progress, streamMode,
                        resolveEffectiveConversationId(null));
                if (generated == null || generated.trim().isEmpty()) {
                    break;
                }
                generated = sanitizeForKnowledgeBase(generated);
                if (generated.length() > MAX_SECTION_CONTENT_LENGTH) {
                    generated = generated.substring(0, MAX_SECTION_CONTENT_LENGTH) + "\n\n_...内容已截断（防止知识库过长）_";
                }
                confidence = estimateConfidence(generated);
                int newFacts = countNewFacts(sectionContent, generated);
                lastNewFacts = newFacts;
                if (newFacts < 3) stableRounds++;
                sectionContent = generated.trim();
                lastGenerated = sectionContent;
                if (stableRounds >= 1 && confidence >= MIN_CONFIDENCE) {
                    sectionConverged = true;
                    break;
                }
            }

            if (sectionConverged) converged++;
            md = replaceSection(md, section, lastGenerated);
            Map<String, Object> stat = new LinkedHashMap<>();
            stat.put("converged", sectionConverged);
            stat.put("confidence", confidence);
            stat.put("contentLength", lastGenerated == null ? 0 : lastGenerated.length());
            stat.put("newFacts", lastNewFacts);
            sectionStats.put(section, stat);
            progress.send("section_done", statWithSection(section, i + 1, stat));
        }

        int coveredSections = 0;
        for (int i = 0; i < KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size(); i++) {
            String section = KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.get(i);
            String sectionBody = extractSection(md, section);
            if (isSectionCovered(sectionBody)) coveredSections++;
        }

        result.mdContent = md;
        result.totalSections = KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size();
        result.convergedSections = converged;
        result.iterationRounds = rounds;
        result.sectionCoverage = result.totalSections == 0 ? 0.0d : (double) coveredSections / (double) result.totalSections;
        JSONObject state = new JSONObject();
        state.put("sectionCoverage", result.sectionCoverage);
        state.put("totalSections", result.totalSections);
        state.put("convergedSections", result.convergedSections);
        state.put("iterationRounds", result.iterationRounds);
        state.put("sections", sectionStats);
        result.sectionStatesJson = state.toJSONString();
        return result;
    }

    private IterativeResult runReadWriteEnhancement(Long projectId,
                                                    String projectName,
                                                    String version,
                                                    Path archivePath,
                                                    String seedMd,
                                                    List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
                                                    List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
                                                    List<KnowledgeBaseMdBuilder.Snippet> configSnippets,
                                                    ProgressListener progress,
                                                    boolean streamMode) {
        IterativeResult result = new IterativeResult();
        BuildSessionContext ctx = new BuildSessionContext();
        ctx.setProjectId(projectId);
        ctx.setProjectName(projectName);
        ctx.setProjectVersion(version);
        ctx.setArchivePath(archivePath);
        ctx.setPhase("reading");
        ctx.setMaxRounds(MAX_READ_ROUNDS);
        initBuildSessionConversation(ctx);

        List<KnowledgeBaseMdBuilder.Snippet> allSnippets = new ArrayList<>();
        allSnippets.addAll(sourceSnippets);
        allSnippets.addAll(docSnippets);
        allSnippets.addAll(configSnippets);
        List<ManifestItem> manifest = buildManifest(allSnippets);
        Map<String, KnowledgeBaseMdBuilder.Snippet> manifestMap = new LinkedHashMap<>();
        for (KnowledgeBaseMdBuilder.Snippet snippet : allSnippets) {
            manifestMap.put(snippet.getPath(), snippet);
            ctx.getAllowedPaths().add(snippet.getPath());
        }

        // 构建全量目录树并扩展 manifest（AI 可按需请求任意文本文件）
        Map<String, String> zipEntryMap = buildZipEntryMap(archivePath);
        String directoryTree = buildDirectoryTree(zipEntryMap);
        Set<String> preExtractedPaths = new LinkedHashSet<>(ctx.getAllowedPaths());
        expandManifestFromZip(zipEntryMap, preExtractedPaths, manifest, manifestMap, ctx.getAllowedPaths());
        // 扩展后重排：score 降序，同分按路径字典序，保证 manifestJson "按重要性排序" 描述准确
        manifest.sort((a, b) -> {
            int cmp = Integer.compare(b.getScore(), a.getScore());
            return cmp != 0 ? cmp : nullSafe(a.getPath()).compareTo(nullSafe(b.getPath()));
        });

        Map<String, FileSupplyItem> suppliedFiles = new LinkedHashMap<>();
        List<String> focusTopics = new ArrayList<>();
        List<FileSupplyItem> lastRoundSupplied = Collections.emptyList();

        for (int round = 1; round <= MAX_READ_ROUNDS; round++) {
            if (progress.isCancelled()) break;
            ctx.setRound(round);
            progress.progress(20 + round * 8, 0, round, "读取状态：AI按需请求文件");
            progress.send("file_manifest", buildManifestEvent(round, manifest));

            AIFileRequest request = askAiForFileRequest(ctx, manifest, suppliedFiles, lastRoundSupplied, focusTopics, round > 1, directoryTree, progress);
            if (request == null) {
                log.warn("AI 返回无效格式，触发格式修复重问 round={}", round);
                request = retryAiForFileRequest(ctx, progress);
                if (request == null) {
                    log.warn("格式修复重问仍失败，降级使用默认文件补充 round={}", round);
                    request = buildDefaultFileRequest(manifest, suppliedFiles);
                }
            }
            if (request.getFocusTopics() != null && !request.getFocusTopics().isEmpty()) {
                focusTopics = request.getFocusTopics();
            }
            progress.send("file_request", buildRequestEvent(round, request));

            if (request.isEnoughContext() || "enough_context".equalsIgnoreCase(nullSafe(request.getIntent()))) {
                break;
            }

            List<String> blockedPaths = new ArrayList<>();
            List<FileSupplyItem> newSupplied = supplyRequestedFiles(request, manifestMap, suppliedFiles, blockedPaths, zipEntryMap, archivePath);
            lastRoundSupplied = newSupplied;
            progress.send("file_supplied", buildSuppliedEvent(round, newSupplied, blockedPaths));
            if (newSupplied.isEmpty()) {
                break;
            }
            if (suppliedFiles.size() >= MAX_TOTAL_SUPPLIED_FILES) {
                break;
            }
        }

        progress.status("writing", "写入状态：AI生成最终知识库文档");
        Map<String, Object> mdGenerating = new LinkedHashMap<>();
        mdGenerating.put("progress", 90);
        progress.send("md_generating", mdGenerating);
        String finalMd = generateFinalMarkdown(ctx, manifest, suppliedFiles, focusTopics, streamMode, progress);
        if (finalMd == null || finalMd.trim().isEmpty()) {
            finalMd = seedMd;
        }
        finalMd = sanitizeForKnowledgeBase(finalMd);

        // 写入门禁校验（附录C）
        KbValidationResult vr = validateKbContent(finalMd);
        String qualityStatus = "COMPLETE";
        List<String> validationIssues = new ArrayList<>();
        if (!vr.passed) {
            log.warn("首次写入校验失败，触发重生成: {}", vr.issues);
            Map<String, Object> retryEvent = new LinkedHashMap<>();
            retryEvent.put("progress", 95);
            retryEvent.put("retry", true);
            progress.send("md_generating", retryEvent);
            String retryMd = generateFinalMarkdown(ctx, manifest, suppliedFiles, focusTopics, streamMode, progress);
            if (retryMd != null && !retryMd.trim().isEmpty()) {
                retryMd = sanitizeForKnowledgeBase(retryMd);
                KbValidationResult retryVr = validateKbContent(retryMd);
                finalMd = retryMd;
                if (!retryVr.passed) {
                    qualityStatus = "PARTIAL";
                    validationIssues = retryVr.issues;
                    log.warn("重生成后仍校验不通过，以 PARTIAL 落库: {}", retryVr.issues);
                }
            } else {
                qualityStatus = "PARTIAL";
                validationIssues = vr.issues;
            }
        }
        result.qualityStatus = qualityStatus;
        result.validationIssues = validationIssues;

        int coveredSections = 0;
        for (String section : KnowledgeBaseMdBuilder.REQUIRED_SECTIONS) {
            if (isSectionCovered(extractSection(finalMd, section))) coveredSections++;
        }
        result.mdContent = finalMd;
        result.totalSections = KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size();
        result.iterationRounds = ctx.getRound();
        result.convergedSections = coveredSections;
        result.sectionCoverage = result.totalSections == 0 ? 0.0d : ((double) coveredSections / (double) result.totalSections);
        JSONObject state = new JSONObject();
        state.put("mode", "read_write");
        state.put("sectionCoverage", result.sectionCoverage);
        state.put("totalSections", result.totalSections);
        state.put("convergedSections", result.convergedSections);
        state.put("iterationRounds", result.iterationRounds);
        state.put("suppliedCount", suppliedFiles.size());
        state.put("manifestCount", manifest.size());
        result.sectionStatesJson = state.toJSONString();
        return result;
    }

    private List<ManifestItem> buildManifest(List<KnowledgeBaseMdBuilder.Snippet> snippets) {
        List<ManifestItem> manifest = new ArrayList<>();
        if (snippets == null) return manifest;
        for (KnowledgeBaseMdBuilder.Snippet snippet : snippets) {
            ManifestItem item = new ManifestItem();
            item.setPath(snippet.getPath());
            item.setKind(resolveKind(snippet.getPath()));
            item.setSummary(truncateText(oneLine(snippet.getContent()), 180));
            item.setSize(snippet.getContent() == null ? 0 : snippet.getContent().length());
            item.setScore(computeManifestScore(snippet));
            manifest.add(item);
        }
        manifest.sort((a, b) -> Integer.compare(b.getScore(), a.getScore()));
        return manifest;
    }

    private String resolveKind(String path) {
        String lower = nullSafe(path).toLowerCase(Locale.ROOT);
        if (lower.startsWith("src:")) return "source";
        if (lower.startsWith("cfg:")) return "config";
        if (lower.startsWith("doc:")) return "doc";
        return "other";
    }

    private int computeManifestScore(KnowledgeBaseMdBuilder.Snippet snippet) {
        if (snippet == null) return 0;
        String text = (nullSafe(snippet.getPath()) + " " + nullSafe(snippet.getContent())).toLowerCase(Locale.ROOT);
        int score = 1;
        if (text.contains("controller") || text.contains("api") || text.contains("mapping")) score += 4;
        if (text.contains("security") || text.contains("auth") || text.contains("jwt")) score += 4;
        if (text.contains("application.yml") || text.contains("properties") || text.contains("docker")) score += 3;
        if (text.contains("service") || text.contains("repository")) score += 2;
        return score;
    }

    private AIFileRequest askAiForFileRequest(BuildSessionContext ctx,
                                              List<ManifestItem> manifest,
                                              Map<String, FileSupplyItem> suppliedFiles,
                                              List<FileSupplyItem> lastRoundSupplied,
                                              List<String> focusTopics,
                                              boolean followupRound,
                                              String directoryTree,
                                              ProgressListener progress) {
        Map<String, String> model = new LinkedHashMap<>();
        model.put("projectName", nullSafe(ctx.getProjectName()));
        model.put("projectVersion", nullSafe(ctx.getProjectVersion()));
        model.put("round", String.valueOf(ctx.getRound()));
        model.put("maxRounds", String.valueOf(ctx.getMaxRounds()));
        model.put("suppliedCount", String.valueOf(suppliedFiles.size()));
        model.put("maxTotalFiles", String.valueOf(MAX_TOTAL_SUPPLIED_FILES));
        model.put("maxFilesPerRound", String.valueOf(MAX_FILES_PER_ROUND));
        model.put("requiredSections", sectionsAsBulletList());
        model.put("suppliedPathsJson", JSON.toJSONString(new ArrayList<>(suppliedFiles.keySet())));
        model.put("manifestJson", JSON.toJSONString(manifest));
        model.put("manifestRemainingJson", JSON.toJSONString(filterRemainingManifest(manifest, suppliedFiles)));
        model.put("directoryTree", nullSafe(directoryTree));
        model.put("newSuppliedJson", JSON.toJSONString(Collections.emptyList()));
        if (followupRound) {
            model.put("newSuppliedJson", JSON.toJSONString(lastRoundSupplied));
        }
        String template = followupRound ? READ_FOLLOWUP_TEMPLATE : READ_MANIFEST_TEMPLATE;
        String prompt = promptTemplateService.render(template, model);
        if (prompt == null || prompt.trim().isEmpty()) return null;

        // 超长提示词自动分批：第N轮-1次、第N轮-2次...
        if (prompt.length() <= MAX_READ_PROMPT_CHARS_PER_DIALOG) {
            return askAiForFileRequestSingle(ctx, prompt, followupRound ? "read-followup" : "read-manifest", progress);
        }

        List<ManifestItem> candidates = filterRemainingManifest(manifest, suppliedFiles);
        if (candidates.isEmpty()) {
            candidates = manifest == null ? Collections.<ManifestItem>emptyList() : manifest;
        }
        if (candidates.isEmpty()) {
            return askAiForFileRequestSingle(ctx, prompt, followupRound ? "read-followup" : "read-manifest", progress);
        }

        AIFileRequest merged = new AIFileRequest();
        merged.setIntent("request_more");
        merged.setEnoughContext(false);
        merged.setReason("分批读取");
        merged.setRequestedPaths(new ArrayList<String>());
        merged.setFocusTopics(new ArrayList<String>());
        int subRound = 0;

        for (int i = 0; i < candidates.size(); i += MAX_MANIFEST_ITEMS_PER_DIALOG) {
            int end = Math.min(candidates.size(), i + MAX_MANIFEST_ITEMS_PER_DIALOG);
            List<ManifestItem> batch = candidates.subList(i, end);
            subRound++;

            Map<String, String> partModel = new LinkedHashMap<String, String>(model);
            partModel.put("manifestJson", JSON.toJSONString(batch));
            partModel.put("manifestRemainingJson", JSON.toJSONString(batch));
            String partPrompt = promptTemplateService.render(template, partModel);
            if (partPrompt == null || partPrompt.trim().isEmpty()) continue;
            if (partPrompt.length() > MAX_READ_PROMPT_CHARS_PER_DIALOG) {
                partPrompt = partPrompt.substring(0, MAX_READ_PROMPT_CHARS_PER_DIALOG)
                        + "\n\n...[输入过长，已截断并分批继续]...";
            }

            progress.status("reading", "读取状态：第 " + ctx.getRound() + " 轮-" + subRound + " 次分批对话");
            AIFileRequest part = askAiForFileRequestSingle(
                    ctx, partPrompt, (followupRound ? "read-followup" : "read-manifest") + "-part-" + subRound, progress);
            if (part == null) continue;
            mergeFileRequest(merged, part);
            if (part.isEnoughContext()) {
                merged.setEnoughContext(true);
                break;
            }
        }
        return merged.getRequestedPaths() == null || merged.getRequestedPaths().isEmpty() ? null : merged;
    }

    private AIFileRequest askAiForFileRequestSingle(BuildSessionContext ctx, String prompt, String section, ProgressListener progress) {
        Map<String, Object> promptEvent = new LinkedHashMap<String, Object>();
        promptEvent.put("section", section);
        promptEvent.put("round", ctx.getRound());
        promptEvent.put("prompt", prompt);
        progress.send("section_prompt", promptEvent);

        DifyBlockingResult difyResult = askDifyWithSessionStreaming(
                prompt, ctx.getConversationId(), "read-response", ctx.getRound(), progress);
        syncBuildConversationId(ctx, difyResult.conversationId);
        return parseAIFileRequest(difyResult.answer);
    }

    private void mergeFileRequest(AIFileRequest merged, AIFileRequest part) {
        if (merged == null || part == null) return;
        if (part.getReason() != null && !part.getReason().trim().isEmpty()) {
            String old = merged.getReason() == null ? "" : merged.getReason();
            if (old.isEmpty()) merged.setReason(part.getReason());
            else merged.setReason(old + " | " + part.getReason());
        }
        if (part.getFocusTopics() != null) {
            Set<String> focus = new LinkedHashSet<String>(merged.getFocusTopics() == null ? Collections.<String>emptyList() : merged.getFocusTopics());
            focus.addAll(part.getFocusTopics());
            merged.setFocusTopics(new ArrayList<String>(focus));
        }
        if (part.getRequestedPaths() != null) {
            Set<String> paths = new LinkedHashSet<String>(merged.getRequestedPaths() == null ? Collections.<String>emptyList() : merged.getRequestedPaths());
            paths.addAll(part.getRequestedPaths());
            merged.setRequestedPaths(new ArrayList<String>(paths));
        }
    }

    private List<ManifestItem> filterRemainingManifest(List<ManifestItem> manifest, Map<String, FileSupplyItem> suppliedFiles) {
        List<ManifestItem> remaining = new ArrayList<>();
        for (ManifestItem item : manifest) {
            if (!suppliedFiles.containsKey(item.getPath())) {
                remaining.add(item);
            }
        }
        return remaining;
    }

    private AIFileRequest parseAIFileRequest(String aiText) {
        if (aiText == null || aiText.trim().isEmpty()) return null;
        String jsonText = extractJsonObject(aiText);
        if (jsonText == null || jsonText.isEmpty()) return null;
        try {
            JSONObject obj = JSON.parseObject(jsonText);
            AIFileRequest req = new AIFileRequest();
            req.setSchemaVersion(obj.getString("schema_version"));
            req.setIntent(obj.getString("intent"));
            req.setReason(obj.getString("reason"));
            req.setEnoughContext(obj.getBooleanValue("enough_context"));
            JSONArray arr = obj.getJSONArray("requestedPaths");
            List<String> paths = new ArrayList<>();
            if (arr != null) {
                for (int i = 0; i < arr.size(); i++) {
                    String v = arr.getString(i);
                    if (v != null && !v.trim().isEmpty()) paths.add(v.trim());
                }
            }
            req.setRequestedPaths(paths);
            JSONArray topics = obj.getJSONArray("focus_topics");
            List<String> focus = new ArrayList<>();
            if (topics != null) {
                for (int i = 0; i < topics.size(); i++) {
                    String t = topics.getString(i);
                    if (t != null && !t.trim().isEmpty()) focus.add(t.trim());
                }
            }
            req.setFocusTopics(focus);
            return req;
        } catch (Exception e) {
            log.warn("解析 AIFileRequest 失败: {}", e.getMessage());
            return null;
        }
    }

    private String extractJsonObject(String text) {
        if (text == null) return "";
        String cleaned = text.trim()
                .replace("```json", "").replace("```", "").trim();
        // 扫描所有顶层 {} 块，取最后一个（AI 通常在解释文字后输出 JSON）
        String lastCandidate = "";
        int i = 0;
        while (i < cleaned.length()) {
            if (cleaned.charAt(i) == '{') {
                int depth = 0;
                boolean inStr = false;
                int j = i;
                while (j < cleaned.length()) {
                    char c = cleaned.charAt(j);
                    if (c == '"' && (j == 0 || cleaned.charAt(j - 1) != '\\')) inStr = !inStr;
                    if (!inStr) {
                        if (c == '{') depth++;
                        else if (c == '}') {
                            depth--;
                            if (depth == 0) {
                                lastCandidate = cleaned.substring(i, j + 1);
                                i = j;
                                break;
                            }
                        }
                    }
                    j++;
                }
            }
            i++;
        }
        return lastCandidate;
    }

    private String sectionsAsBulletList() {
        StringBuilder sb = new StringBuilder();
        for (String s : KnowledgeBaseMdBuilder.REQUIRED_SECTIONS) {
            sb.append("- ").append(s).append("\n");
        }
        return sb.toString().trim();
    }

    private AIFileRequest retryAiForFileRequest(BuildSessionContext ctx, ProgressListener progress) {
        String repairPrompt = "你的上一条回复格式不正确，后端无法解析。请【只输出】一段合法 JSON，不要任何说明文字，不要 Markdown 代码块，严格遵循：\n"
                + "{\n  \"schema_version\": \"v1\",\n  \"intent\": \"request_more\" 或 \"enough_context\",\n"
                + "  \"requestedPaths\": [\"path1\", \"path2\"],\n  \"reason\": \"理由\",\n"
                + "  \"focus_topics\": [],\n  \"enough_context\": true 或 false\n}";

        Map<String, Object> retryPromptEvent = new LinkedHashMap<>();
        retryPromptEvent.put("section", "read-repair");
        retryPromptEvent.put("round", ctx.getRound());
        retryPromptEvent.put("prompt", repairPrompt);
        progress.send("section_prompt", retryPromptEvent);

        DifyBlockingResult result = askDifyWithSessionStreaming(
                repairPrompt, ctx.getConversationId(), "read-repair-response", ctx.getRound(), progress);
        syncBuildConversationId(ctx, result.conversationId);

        return parseAIFileRequest(result.answer);
    }

    private AIFileRequest buildDefaultFileRequest(List<ManifestItem> manifest, Map<String, FileSupplyItem> suppliedFiles) {
        AIFileRequest req = new AIFileRequest();
        req.setIntent("request_more");
        req.setEnoughContext(false);
        req.setReason("模型返回无效协议，按默认高分文件补充");
        List<String> paths = new ArrayList<>();
        for (ManifestItem item : manifest) {
            if (!suppliedFiles.containsKey(item.getPath())) {
                paths.add(item.getPath());
                if (paths.size() >= Math.min(3, MAX_FILES_PER_ROUND)) break;
            }
        }
        req.setRequestedPaths(paths);
        return req;
    }

    private List<FileSupplyItem> supplyRequestedFiles(AIFileRequest request,
                                                      Map<String, KnowledgeBaseMdBuilder.Snippet> manifestMap,
                                                      Map<String, FileSupplyItem> suppliedFiles,
                                                      List<String> blockedPaths,
                                                      Map<String, String> zipEntryMap,
                                                      Path archivePath) {
        List<FileSupplyItem> supplied = new ArrayList<>();
        if (request == null || request.getRequestedPaths() == null) return supplied;
        int allowed = Math.min(MAX_FILES_PER_ROUND, request.getRequestedPaths().size());
        for (int i = 0; i < allowed; i++) {
            String path = request.getRequestedPaths().get(i);
            if (path == null || path.trim().isEmpty()) continue;
            if (path.contains("..") || path.startsWith("/")) {
                blockedPaths.add(path);
                continue;
            }
            if (suppliedFiles.containsKey(path)) continue;

            String content = null;
            KnowledgeBaseMdBuilder.Snippet snippet = manifestMap.get(path);
            if (snippet != null && !snippet.getContent().isEmpty()) {
                // 预提取内容直接使用
                content = snippet.getContent();
            } else if (zipEntryMap != null && zipEntryMap.containsKey(path)) {
                // 按需从 zip 读取
                content = readFromZip(archivePath, zipEntryMap.get(path));
            }

            if (content == null || content.isEmpty()) {
                blockedPaths.add(path);
                continue;
            }

            FileSupplyItem item = new FileSupplyItem();
            item.setPath(path);
            boolean truncated = content.length() > MAX_FILE_CHARS;
            item.setContent(truncated ? content.substring(0, MAX_FILE_CHARS) : content);
            item.setTruncated(truncated);
            supplied.add(item);
            suppliedFiles.put(path, item);
            if (suppliedFiles.size() >= MAX_TOTAL_SUPPLIED_FILES) break;
        }
        return supplied;
    }

    private Map<String, Object> buildManifestEvent(int round, List<ManifestItem> manifest) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("round", round);
        event.put("manifestCount", manifest.size());
        List<String> samplePaths = new ArrayList<>();
        for (int i = 0; i < Math.min(8, manifest.size()); i++) {
            samplePaths.add(manifest.get(i).getPath());
        }
        event.put("samplePaths", samplePaths);
        return event;
    }

    private Map<String, Object> buildRequestEvent(int round, AIFileRequest request) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("round", round);
        event.put("requestedPaths", request == null ? Collections.emptyList() : request.getRequestedPaths());
        event.put("reason", request == null ? "" : request.getReason());
        event.put("enough_context", request != null && request.isEnoughContext());
        return event;
    }

    private Map<String, Object> buildSuppliedEvent(int round, List<FileSupplyItem> supplied, List<String> blockedPaths) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("round", round);
        event.put("suppliedCount", supplied.size());
        List<String> paths = new ArrayList<>();
        int truncatedCount = 0;
        for (FileSupplyItem item : supplied) {
            paths.add(item.getPath());
            if (item.isTruncated()) truncatedCount++;
        }
        event.put("paths", paths);
        event.put("truncatedCount", truncatedCount);
        event.put("blockedPaths", blockedPaths != null ? blockedPaths : Collections.emptyList());
        return event;
    }

    private String generateFinalMarkdown(BuildSessionContext ctx,
                                         List<ManifestItem> manifest,
                                         Map<String, FileSupplyItem> suppliedFiles,
                                         List<String> focusTopics,
                                         boolean streamMode,
                                         ProgressListener progress) {
        Map<String, String> model = new LinkedHashMap<>();
        model.put("projectName", nullSafe(ctx.getProjectName()));
        model.put("projectId", ctx.getProjectId() != null ? String.valueOf(ctx.getProjectId()) : "");
        model.put("projectVersion", nullSafe(ctx.getProjectVersion()));
        model.put("roundsUsed", String.valueOf(ctx.getRound()));
        model.put("suppliedCount", String.valueOf(suppliedFiles.size()));
        model.put("requiredSections", sectionsAsBulletList());
        model.put("manifestJson", JSON.toJSONString(manifest));
        model.put("suppliedFilesJson", JSON.toJSONString(new ArrayList<>(suppliedFiles.values())));
        List<String> safeTopics = focusTopics == null ? Collections.emptyList() : focusTopics;
        String topicsStr = safeTopics.isEmpty() ? "（无特定主题）"
                : safeTopics.stream().map(t -> "- " + t).collect(java.util.stream.Collectors.joining("\n"));
        model.put("focusTopics", topicsStr);
        model.put("insufficientContextNotice", suppliedFiles.size() < 3 ? "注意：当前证据较少，请在不确定项中明确证据不足。" : "");
        String prompt = promptTemplateService.render(WRITE_FINAL_TEMPLATE, model);
        if (prompt == null || prompt.trim().isEmpty()) return "";

        // 将写入阶段提示词也通过 section_prompt 发给前端（可选展示）
        Map<String, Object> promptEvent = new LinkedHashMap<>();
        promptEvent.put("section", "write-final");
        promptEvent.put("round", ctx.getRound());
        promptEvent.put("prompt", prompt);
        progress.send("section_prompt", promptEvent);

        // 写入态传入真实 progress，让 section_token 流式事件到达前端
        String md = askDifyForSection(prompt, "write-final", ctx.getRound(), progress, streamMode, ctx.getConversationId());
        if (md == null || md.trim().isEmpty()) {
            md = askDifyForSectionBlocking(prompt, ctx.getConversationId());
        }
        return md == null ? "" : md.trim();
    }

    private String buildSectionQuestion(String section, String currentContent,
                                        List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
                                        List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
                                        List<KnowledgeBaseMdBuilder.Snippet> configSnippets) {
        Map<String, String> model = new LinkedHashMap<>();
        model.put("section", nullSafe(section));
        model.put("currentDraft", nullSafe(currentContent));
        model.put("sectionGuidance", buildSectionGuidance(section));
        model.put("evidenceList", buildEvidenceForSection(section, sourceSnippets, docSnippets, configSnippets));
        String rendered = promptTemplateService.render(SECTION_PROMPT_TEMPLATE, model);
        if (rendered != null && !rendered.trim().isEmpty()) {
            return rendered;
        }
        // 模板加载失败时保持兼容回退，避免阻断构建链路
        return buildSectionQuestionFallback(section, currentContent, sourceSnippets, docSnippets, configSnippets);
    }

    private String buildSectionQuestionFallback(String section, String currentContent,
                                                List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
                                                List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
                                                List<KnowledgeBaseMdBuilder.Snippet> configSnippets) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("你是系统知识库编写助手。请仅输出 Markdown 内容，不要解释。\n");
        prompt.append("目标章节：").append(section).append("\n");
        prompt.append("要求：强调系统整体架构、模块、认证、接口、配置；禁止漏洞内容。\n");
        prompt.append("必须包含证据路径（如 `src:xxx` / `cfg:xxx` / `doc:xxx`）。\n\n");
        prompt.append("当前章节草稿：\n").append(nullSafe(currentContent)).append("\n\n");
        prompt.append("可用证据样本：\n");
        appendPromptSnippetsFallback(prompt, "源码", sourceSnippets, 6);
        appendPromptSnippetsFallback(prompt, "文档", docSnippets, 4);
        appendPromptSnippetsFallback(prompt, "配置", configSnippets, 4);
        prompt.append("\n请输出改进后的该章节正文（不要再输出章节标题）。");
        return prompt.toString();
    }

    private void appendPromptSnippetsFallback(StringBuilder prompt, String label,
                                              List<KnowledgeBaseMdBuilder.Snippet> snippets, int limit) {
        prompt.append("[").append(label).append("]\n");
        if (snippets == null || snippets.isEmpty()) {
            prompt.append("- 无\n");
            return;
        }
        int max = Math.min(limit, snippets.size());
        for (int i = 0; i < max; i++) {
            KnowledgeBaseMdBuilder.Snippet s = snippets.get(i);
            prompt.append("- ").append(s.getPath()).append("\n");
        }
    }

    private String buildEvidenceForSection(String section,
                                           List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
                                           List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
                                           List<KnowledgeBaseMdBuilder.Snippet> configSnippets) {
        StringBuilder sb = new StringBuilder();
        appendEvidenceGroup(sb, "源码", section, sourceSnippets, 5);
        appendEvidenceGroup(sb, "文档", section, docSnippets, 3);
        appendEvidenceGroup(sb, "配置", section, configSnippets, 3);
        return sb.toString().trim();
    }

    private void appendEvidenceGroup(StringBuilder sb, String label, String section,
                                     List<KnowledgeBaseMdBuilder.Snippet> snippets, int limit) {
        sb.append("[").append(label).append("]\n");
        if (snippets == null || snippets.isEmpty()) {
            sb.append("- 无\n");
            return;
        }
        List<KnowledgeBaseMdBuilder.Snippet> selected = pickSectionSnippets(section, snippets, limit);
        if (selected.isEmpty()) {
            sb.append("- 无\n");
            return;
        }
        for (int i = 0; i < selected.size(); i++) {
            KnowledgeBaseMdBuilder.Snippet snippet = selected.get(i);
            sb.append(i + 1)
                    .append(". ")
                    .append(snippet.getPath())
                    .append("\n")
                    .append("   摘要: ")
                    .append(truncateText(oneLine(snippet.getContent()), MAX_EVIDENCE_SNIPPET_CHARS))
                    .append("\n");
        }
    }

    private List<KnowledgeBaseMdBuilder.Snippet> pickSectionSnippets(String section,
                                                                      List<KnowledgeBaseMdBuilder.Snippet> snippets,
                                                                      int limit) {
        if (snippets == null || snippets.isEmpty()) return Collections.emptyList();
        List<KnowledgeBaseMdBuilder.Snippet> copy = new ArrayList<>(snippets);
        copy.sort((a, b) -> Integer.compare(
                scoreSectionRelevance(section, b),
                scoreSectionRelevance(section, a)
        ));
        int max = Math.min(limit, copy.size());
        return new ArrayList<>(copy.subList(0, max));
    }

    private int scoreSectionRelevance(String section, KnowledgeBaseMdBuilder.Snippet snippet) {
        if (snippet == null) return 0;
        String title = section == null ? "" : section.toLowerCase(Locale.ROOT);
        String text = (nullSafe(snippet.getPath()) + "\n" + nullSafe(snippet.getContent())).toLowerCase(Locale.ROOT);
        int score = 0;
        List<String> keywords = new ArrayList<>();
        if (title.contains("认证") || title.contains("授权")) {
            keywords = Arrays.asList("auth", "jwt", "token", "security", "login", "permission", "role", "oauth");
        } else if (title.contains("接口") || title.contains("服务")) {
            keywords = Arrays.asList("controller", "api", "request", "response", "service", "endpoint", "mapping");
        } else if (title.contains("部署") || title.contains("运行")) {
            keywords = Arrays.asList("docker", "k8s", "deploy", "profile", "application.yml", "properties", "env");
        } else if (title.contains("数据") || title.contains("配置")) {
            keywords = Arrays.asList("config", "properties", "yaml", "repository", "entity", "table", "redis", "mysql");
        } else if (title.contains("架构") || title.contains("模块")) {
            keywords = Arrays.asList("module", "package", "service", "component", "architecture", "domain");
        } else {
            keywords = Arrays.asList("service", "controller", "config", "module");
        }
        for (int i = 0; i < keywords.size(); i++) {
            if (text.contains(keywords.get(i))) score += 3;
        }
        if (text.contains("src:")) score += 1;
        if (text.contains("cfg:")) score += 1;
        if (text.contains("doc:")) score += 1;
        return score;
    }

    private String buildSectionGuidance(String section) {
        if (section == null) return "聚焦系统事实，避免推测。";
        if (section.contains("认证") || section.contains("授权")) {
            return "说明认证入口、凭据形态、鉴权链路与角色边界，避免安全漏洞叙述。";
        }
        if (section.contains("接口") || section.contains("服务")) {
            return "聚焦接口分层、主要入参与出参语义、服务依赖关系与调用路径。";
        }
        if (section.contains("部署") || section.contains("运行")) {
            return "说明运行环境、部署形态、关键配置项及其生效条件。";
        }
        if (section.contains("模块") || section.contains("架构")) {
            return "明确模块职责、边界与协作关系，避免泛泛描述。";
        }
        return "基于证据提炼系统事实，标注不确定项。";
    }

    private String oneLine(String text) {
        if (text == null) return "";
        return text.replaceAll("\\s+", " ").trim();
    }

    private String truncateText(String text, int maxChars) {
        if (text == null) return "";
        if (text.length() <= maxChars) return text;
        return text.substring(0, maxChars) + "...";
    }

    private Map<String, Object> statWithSection(String section, int sectionIndex, Map<String, Object> stat) {
        Map<String, Object> payload = new LinkedHashMap<>(stat);
        payload.put("section", section);
        payload.put("sectionIndex", sectionIndex);
        return payload;
    }

    private String askDifyForSection(String question, String section, int round,
                                     ProgressListener progress, boolean streamMode, String conversationId) {
        if (progress.isCancelled()) return null;
        boolean streamingEnabled = streamMode && getBooleanEnv("RAG_STREAMING_ENABLED", true);
        if (streamingEnabled) {
            String streamed = askDifyForSectionStreaming(question, section, round, progress, conversationId);
            if (streamed != null && !streamed.trim().isEmpty()) {
                return streamed;
            }
            if (progress.isCancelled()) return null;
            log.warn("章节流式补全失败，回退 blocking 模式 section={}", section);
        }
        return askDifyForSectionBlocking(question, conversationId);
    }

    enum RagErrorType {
        SUCCESS, EMPTY_RESPONSE, QUOTA_EXCEEDED, RATE_LIMITED, NETWORK_ERROR, SERVER_ERROR, UNKNOWN_ERROR;
        boolean isRecoverable() {
            return this == QUOTA_EXCEEDED || this == NETWORK_ERROR || this == RATE_LIMITED;
        }
    }

    private static class DifyBlockingResult {
        final String answer;
        final String conversationId;
        final RagErrorType errorType;
        DifyBlockingResult(String answer, String conversationId) {
            this(answer, conversationId, answer != null && !answer.trim().isEmpty()
                    ? RagErrorType.SUCCESS : RagErrorType.EMPTY_RESPONSE);
        }
        DifyBlockingResult(String answer, String conversationId, RagErrorType errorType) {
            this.answer = answer;
            this.conversationId = conversationId;
            this.errorType = errorType;
        }
    }

    /** 支持 session 复用的 blocking 调用，检测 HTTP 状态码以区分可恢复错误 */
    private DifyBlockingResult askDifyBlockingWithSession(String question, String conversationId) {
        String effectiveConversationId = resolveEffectiveConversationId(conversationId);
        String apiKey = resolveScopedDifyApiKey();
        String apiUrl = getEnvValue("DIFY_API_URL", DEFAULT_DIFY_BASE + "/v1/chat-messages");
        try {
            HttpURLConnection conn = openConn(apiUrl, apiKey, "POST");
            Map<String, Object> body = new HashMap<>();
            body.put("query", question);
            body.put("user", resolveDifyUserId());
            body.put("inputs", buildRagInputs());
            body.put("response_mode", "blocking");
            if (effectiveConversationId != null && !effectiveConversationId.isEmpty()) {
                body.put("conversation_id", effectiveConversationId);
            }
            try (OutputStream os = conn.getOutputStream()) {
                os.write(JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8));
            }
            int httpCode = conn.getResponseCode();
            if (httpCode == 402) {
                log.warn("Dify 余额不足 (HTTP 402)");
                return new DifyBlockingResult(null, conversationId, RagErrorType.QUOTA_EXCEEDED);
            }
            if (httpCode == 429) {
                log.warn("Dify 请求限速 (HTTP 429)");
                return new DifyBlockingResult(null, conversationId, RagErrorType.RATE_LIMITED);
            }
            if (httpCode >= 500) {
                log.warn("Dify 服务端错误 (HTTP {})", httpCode);
                return new DifyBlockingResult(null, conversationId, RagErrorType.SERVER_ERROR);
            }
            JSONObject resp = readResponseWithCode(conn, httpCode);
            if (resp == null) return new DifyBlockingResult(null, conversationId, RagErrorType.EMPTY_RESPONSE);
            // 某些 Dify 版本以 HTTP 200 返回余额错误
            String errCode = resp.getString("code");
            if ("quota_exceeded".equals(errCode) || "insufficient_quota".equals(errCode)) {
                log.warn("Dify 余额不足 (body code={})", errCode);
                return new DifyBlockingResult(null, conversationId, RagErrorType.QUOTA_EXCEEDED);
            }
            String answer = resp.getString("answer");
            if (answer == null || answer.trim().isEmpty()) {
                JSONObject data = resp.getJSONObject("data");
                if (data != null) answer = data.getString("answer");
            }
            String returnedConvId = resp.getString("conversation_id");
            if (returnedConvId == null || returnedConvId.isEmpty()) returnedConvId = effectiveConversationId;
            persistReturnedConversationId(returnedConvId);
            return new DifyBlockingResult(answer, returnedConvId);
        } catch (java.net.SocketTimeoutException | java.net.ConnectException e) {
            log.warn("Dify 网络错误: {} (connectTimeoutMs={}, readTimeoutMs={})",
                    e.getMessage(), getDifyConnectTimeoutMs(), getDifyReadTimeoutMs());
            return new DifyBlockingResult(null, conversationId, RagErrorType.NETWORK_ERROR);
        } catch (Exception e) {
            log.warn("LLM blocking 调用失败: {}", e.getMessage());
            return new DifyBlockingResult(null, conversationId, RagErrorType.UNKNOWN_ERROR);
        }
    }

    /**
     * 流式优先的会话调用：边收边向前端发送 section_token，实现实时回显。
     * 若流式失败则回退 blocking，避免中断主流程。
     */
    private DifyBlockingResult askDifyWithSessionStreaming(String question, String conversationId,
                                                           String section, int round,
                                                           ProgressListener progress) {
        String effectiveConversationId = resolveEffectiveConversationId(conversationId);
        String apiKey = resolveScopedDifyApiKey();
        String apiUrl = getEnvValue("DIFY_API_URL", DEFAULT_DIFY_BASE + "/v1/chat-messages");
        DifyStreamClient client = new DifyStreamClient(apiKey, apiUrl);
        CountDownLatch latch = new CountDownLatch(1);
        StringBuilder content = new StringBuilder();
        final String[] convIdHolder = {effectiveConversationId};
        final String[] errHolder = {""};
        final boolean[] failed = {false};
        final long[] lastSent = {0L};
        final long[] lastChunkAt = {System.currentTimeMillis()};
        final boolean[] hasChunk = {false};
        final StringBuilder pendingChunk = new StringBuilder();

        client.sendStreamingMessage(
                question,
                buildRagInputs(),
                resolveDifyUserId(),
                effectiveConversationId,
                event -> {
                    if (event.getConversationId() != null && !event.getConversationId().isEmpty()) {
                        convIdHolder[0] = event.getConversationId();
                    }
                    String chunk = event.getAnswer();
                    if (chunk == null || chunk.isEmpty()) {
                        return;
                    }
                    hasChunk[0] = true;
                    lastChunkAt[0] = System.currentTimeMillis();
                    content.append(chunk);
                    pendingChunk.append(chunk);
                    if (progress == null || progress.isCancelled()) return;
                    long now = System.currentTimeMillis();
                    boolean endsWithPunctuation = pendingChunk.length() > 0
                            && isPunctuationChar(pendingChunk.charAt(pendingChunk.length() - 1));
                    if (now - lastSent[0] < TOKEN_THROTTLE_MS
                            && pendingChunk.length() < 64
                            && !endsWithPunctuation) return;
                    lastSent[0] = now;
                    String flush = pendingChunk.toString();
                    pendingChunk.setLength(0);
                    if (flush.trim().isEmpty()) return;
                    Map<String, Object> tokenEvent = new LinkedHashMap<>();
                    tokenEvent.put("section", section);
                    tokenEvent.put("round", round);
                    tokenEvent.put("chunk", sanitizeForKnowledgeBase(flush));
                    progress.send("section_token", tokenEvent);
                },
                finalConvId -> {
                    if (progress != null && !progress.isCancelled() && pendingChunk.length() > 0) {
                        Map<String, Object> tokenEvent = new LinkedHashMap<>();
                        tokenEvent.put("section", section);
                        tokenEvent.put("round", round);
                        tokenEvent.put("chunk", sanitizeForKnowledgeBase(pendingChunk.toString()));
                        progress.send("section_token", tokenEvent);
                        pendingChunk.setLength(0);
                    }
                    if (finalConvId != null && !finalConvId.isEmpty()) {
                        convIdHolder[0] = finalConvId;
                    }
                    latch.countDown();
                },
                err -> {
                    failed[0] = true;
                    errHolder[0] = err == null ? "" : err;
                    latch.countDown();
                }
        );

        try {
            long startAt = System.currentTimeMillis();
            long lastHeartbeatAt = 0L;
            boolean waitingAnnounced = false;
            boolean finished = false;
            while (!(finished = latch.await(2, TimeUnit.SECONDS))) {
                long now = System.currentTimeMillis();
                long elapsed = now - startAt;
                if (elapsed > 240_000L) {
                    break;
                }
                if (progress == null || progress.isCancelled()) {
                    continue;
                }
                if (!hasChunk[0] && !waitingAnnounced && elapsed >= 6_000L) {
                    progress.status("llm_wait", "模型处理中，等待首个响应分片...");
                    waitingAnnounced = true;
                    lastHeartbeatAt = now;
                    continue;
                }
                if (waitingAnnounced && now - lastHeartbeatAt >= 12_000L && now - lastChunkAt[0] >= 8_000L) {
                    progress.status("llm_wait", "模型仍在处理中，已保持连接，等待更多内容...");
                    lastHeartbeatAt = now;
                }
            }
            if (!finished) {
                log.warn("流式调用超时，回退 blocking section={} round={}", section, round);
                return askDifyBlockingWithSession(question, convIdHolder[0]);
            }
            if (failed[0]) {
                log.warn("流式调用失败，回退 blocking section={} round={} err={}", section, round, errHolder[0]);
                return askDifyBlockingWithSession(question, convIdHolder[0]);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new DifyBlockingResult(null, convIdHolder[0], RagErrorType.NETWORK_ERROR);
        }

        String answer = content.toString();
        if (answer == null || answer.trim().isEmpty()) {
            // 空流也回退 blocking，避免前端无内容且后端解析失败
            return askDifyBlockingWithSession(question, convIdHolder[0]);
        }
        persistReturnedConversationId(convIdHolder[0]);
        return new DifyBlockingResult(answer, convIdHolder[0], RagErrorType.SUCCESS);
    }

    private JSONObject readResponseWithCode(HttpURLConnection conn, int httpCode) throws IOException {
        InputStream is = (httpCode >= 200 && httpCode < 300) ? conn.getInputStream() : conn.getErrorStream();
        if (is == null) return null;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            String body = sb.toString();
            if (!body.isEmpty() && body.startsWith("{")) return JSON.parseObject(body);
        }
        return null;
    }

    private String askDifyForSectionBlocking(String question, String conversationId) {
        return askDifyBlockingWithSession(question, conversationId).answer;
    }

    private String askDifyForSectionStreaming(String question, String section, int round, ProgressListener progress, String conversationId) {
        String apiKey = resolveScopedDifyApiKey();
        String apiUrl = getEnvValue("DIFY_API_URL", DEFAULT_DIFY_BASE + "/v1/chat-messages");
        DifyStreamClient client = new DifyStreamClient(apiKey, apiUrl);
        CountDownLatch latch = new CountDownLatch(1);
        StringBuilder content = new StringBuilder();
        boolean[] failed = {false};
        long[] lastSent = {0L};
        StringBuilder pendingChunk = new StringBuilder();

        client.sendStreamingMessage(
                question,
                buildRagInputs(),
                resolveDifyUserId(),
                conversationId,
                event -> {
                    String chunk = event.getAnswer();
                    if (chunk == null || chunk.isEmpty()) {
                        chunk = event.getMessage();
                    }
                    if (chunk == null || chunk.isEmpty()) return;
                    content.append(chunk);
                    pendingChunk.append(chunk);
                    if (progress.isCancelled()) return;
                    long now = System.currentTimeMillis();
                    boolean endsWithPunctuation = pendingChunk.length() > 0
                            && isPunctuationChar(pendingChunk.charAt(pendingChunk.length() - 1));
                    if (now - lastSent[0] < TOKEN_THROTTLE_MS
                            && pendingChunk.length() < 64
                            && !endsWithPunctuation) return;
                    lastSent[0] = now;
                    String flush = pendingChunk.toString();
                    pendingChunk.setLength(0);
                    if (flush.trim().isEmpty()) return;
                    Map<String, Object> tokenPayload = new LinkedHashMap<>();
                    tokenPayload.put("section", section);
                    tokenPayload.put("round", round);
                    tokenPayload.put("chunk", sanitizeForKnowledgeBase(flush));
                    progress.send("section_token", tokenPayload);
                },
                convId -> {
                    if (!progress.isCancelled() && pendingChunk.length() > 0) {
                        Map<String, Object> tokenPayload = new LinkedHashMap<>();
                        tokenPayload.put("section", section);
                        tokenPayload.put("round", round);
                        tokenPayload.put("chunk", sanitizeForKnowledgeBase(pendingChunk.toString()));
                        progress.send("section_token", tokenPayload);
                        pendingChunk.setLength(0);
                    }
                    latch.countDown();
                },
                err -> {
                    failed[0] = true;
                    latch.countDown();
                }
        );

        try {
            boolean finished = latch.await(180, TimeUnit.SECONDS);
            if (!finished || failed[0]) return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
        return content.toString();
    }

    private Map<String, Object> buildRagInputs() {
        Map<String, Object> inputs = new HashMap<>();
        String modelLevel = getEnvValue("DIFY_MODEL_LEVEL_RAG", MODEL_LEVEL_RAG);
        String normalizedLevel = modelLevel == null || modelLevel.trim().isEmpty()
                ? MODEL_LEVEL_RAG
                : modelLevel.trim();
        inputs.put(MODEL_LEVEL_INPUT_KEY, normalizedLevel);
        // 注入具体 LLM 模型名（Dify 工作流需定义 llm_model 输入变量）
        String llmModel = getEnvValue("DIFY_LLM_MODEL_RAG", "");
        String normalizedModel = "";
        if (llmModel != null && !llmModel.trim().isEmpty()) {
            normalizedModel = llmModel.trim();
            inputs.put(LLM_MODEL_INPUT_KEY, normalizedModel);
        }
        log.info("Dify请求参数 scene=rag hasLlmModel={} llmModel={} modelLevel={}",
                !normalizedModel.isEmpty(), normalizedModel, normalizedLevel);
        return inputs;
    }

    private boolean isTextFile(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String ext : TEXT_EXTENSIONS) {
            if (lower.endsWith(ext)) return true;
        }
        int slash = lower.lastIndexOf('/');
        String filename = slash >= 0 ? lower.substring(slash + 1) : lower;
        return "dockerfile".equals(filename) || "makefile".equals(filename) || ".env".equals(filename);
    }

    private String toManagedPath(String entryName) {
        if (entryName == null) return "";
        String lower = entryName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".yml") || lower.endsWith(".yaml") || lower.endsWith(".properties")
                || lower.endsWith(".xml") || lower.endsWith(".json") || lower.endsWith(".toml")
                || lower.endsWith(".ini") || lower.endsWith(".conf") || lower.endsWith(".gradle")
                || lower.endsWith(".tf") || lower.endsWith(".hcl")) {
            return "cfg:" + entryName;
        }
        if (lower.endsWith(".md") || lower.endsWith(".txt") || lower.endsWith(".adoc") || lower.endsWith(".rst")) {
            return "doc:" + entryName;
        }
        return "src:" + entryName;
    }

    private Map<String, String> buildZipEntryMap(Path archivePath) {
        Map<String, String> result = new LinkedHashMap<>();
        if (archivePath == null || !archivePath.toFile().exists()) return result;
        try (ZipFile zf = new ZipFile(archivePath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                if (RagArchivePathFilter.isBlacklisted(name)) continue;
                if (!isTextFile(name)) continue;
                String managed = toManagedPath(name);
                if (!managed.isEmpty()) result.put(managed, name);
            }
        } catch (Exception e) {
            log.warn("构建 zip 文件索引失败: {}", e.getMessage());
        }
        return result;
    }

    private String buildDirectoryTree(Map<String, String> zipEntryMap) {
        if (zipEntryMap == null || zipEntryMap.isEmpty()) return "（项目文件树不可用）";
        List<String> managedPaths = new ArrayList<>(zipEntryMap.keySet());
        Collections.sort(managedPaths);
        boolean truncated = managedPaths.size() > MAX_DIR_TREE_DISPLAY;
        if (truncated) managedPaths = managedPaths.subList(0, MAX_DIR_TREE_DISPLAY);

        // 构建嵌套树：Map<name, Object>，Object 为 Map（目录）或 String（managed path，叶节点）
        Map<String, Object> root = new LinkedHashMap<>();
        for (String managedPath : managedPaths) {
            int colon = managedPath.indexOf(':');
            String rawPath = colon >= 0 ? managedPath.substring(colon + 1) : managedPath;
            insertPathIntoTree(root, rawPath.split("/"), 0, managedPath);
        }
        StringBuilder sb = new StringBuilder();
        renderTreeNode(sb, root, "");
        if (truncated) {
            sb.append("    └─ ... (共 ").append(zipEntryMap.size())
                    .append(" 个文件，仅展示前 ").append(MAX_DIR_TREE_DISPLAY).append(" 个)\n");
        }
        return sb.toString().trim();
    }

    @SuppressWarnings("unchecked")
    private void insertPathIntoTree(Map<String, Object> node, String[] parts, int idx, String managedPath) {
        if (idx >= parts.length) return;
        String name = parts[idx];
        if (idx == parts.length - 1) {
            node.put(name, managedPath);
        } else {
            Object child = node.get(name);
            if (!(child instanceof Map)) {
                child = new LinkedHashMap<String, Object>();
                node.put(name, child);
            }
            insertPathIntoTree((Map<String, Object>) child, parts, idx + 1, managedPath);
        }
    }

    @SuppressWarnings("unchecked")
    private void renderTreeNode(StringBuilder sb, Map<String, Object> node, String prefix) {
        List<Map.Entry<String, Object>> entries = new ArrayList<>(node.entrySet());
        for (int i = 0; i < entries.size(); i++) {
            boolean last = (i == entries.size() - 1);
            Map.Entry<String, Object> entry = entries.get(i);
            String connector = last ? "└─ " : "├─ ";
            String childPrefix = prefix + (last ? "    " : "│   ");
            if (entry.getValue() instanceof Map) {
                sb.append(prefix).append(connector).append(entry.getKey()).append("/\n");
                renderTreeNode(sb, (Map<String, Object>) entry.getValue(), childPrefix);
            } else {
                // 叶节点：文件名 + managed path（供 AI 直接填入 requestedPaths）
                sb.append(prefix).append(connector).append(entry.getKey())
                        .append("  [").append(entry.getValue()).append("]\n");
            }
        }
    }

    private void expandManifestFromZip(Map<String, String> zipEntryMap,
                                       Set<String> existingPaths,
                                       List<ManifestItem> manifest,
                                       Map<String, KnowledgeBaseMdBuilder.Snippet> manifestMap,
                                       Set<String> allowedPaths) {
        int added = 0;
        for (Map.Entry<String, String> entry : zipEntryMap.entrySet()) {
            String managedPath = entry.getKey();
            if (existingPaths.contains(managedPath)) continue;
            if (manifest.size() >= MAX_MANIFEST_TOTAL) break;
            ManifestItem item = new ManifestItem();
            item.setPath(managedPath);
            item.setKind(resolveKind(managedPath));
            item.setSummary("");
            item.setScore(1);
            item.setSize(0);
            manifest.add(item);
            manifestMap.put(managedPath, new KnowledgeBaseMdBuilder.Snippet(managedPath, ""));
            allowedPaths.add(managedPath);
            added++;
        }
        log.debug("扩展 manifest：新增 {} 个 zip 文件条目（总计 {}）", added, manifest.size());
    }

    private String readFromZip(Path archivePath, String zipEntryName) {
        if (archivePath == null || !archivePath.toFile().exists() || zipEntryName == null) return "";
        try (ZipFile zf = new ZipFile(archivePath.toFile())) {
            ZipEntry entry = zf.getEntry(zipEntryName);
            if (entry == null || entry.isDirectory()) return "";
            try (InputStream is = zf.getInputStream(entry)) {
                return readTextSnippet(is, MAX_FILE_CHARS);
            }
        } catch (Exception e) {
            log.warn("按需读取 zip 文件失败 {}: {}", zipEntryName, e.getMessage());
            return "";
        }
    }

    private String sanitizeForKnowledgeBase(String text) {
        if (text == null) return null;
        // 去掉 Dify 工作流控制事件名（曾被误当作 answer 写入）
        String cleaned = text.replaceAll("(?i)(workflow_started|workflow_finished|node_started|node_finished|message_end)+", "");
        // 去掉模型思考块，避免写入知识库正文
        cleaned = cleaned.replaceAll("(?is)<think>.*?</think>", "");
        // 兼容未闭合 think 标签
        int open = cleaned.toLowerCase(Locale.ROOT).indexOf("<think>");
        if (open >= 0) {
            cleaned = cleaned.substring(0, open);
        }
        return cleaned.trim();
    }

    private int countNewFacts(String before, String after) {
        Set<String> beforeFacts = splitFacts(before);
        Set<String> afterFacts = splitFacts(after);
        int count = 0;
        for (String fact : afterFacts) {
            if (!beforeFacts.contains(fact)) count++;
        }
        return count;
    }

    private Set<String> splitFacts(String text) {
        Set<String> set = new LinkedHashSet<>();
        if (text == null || text.trim().isEmpty()) return set;
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i].trim();
            if (!l.isEmpty()) set.add(l);
        }
        return set;
    }

    private double estimateConfidence(String text) {
        if (text == null || text.trim().isEmpty()) return 0.0d;
        int evidenceCount = 0;
        if (text.contains("src:")) evidenceCount++;
        if (text.contains("cfg:")) evidenceCount++;
        if (text.contains("doc:")) evidenceCount++;
        double lenScore = Math.min(1.0d, (double) text.length() / 600.0d);
        double evidenceScore = Math.min(1.0d, evidenceCount / 2.0d);
        return (lenScore * 0.5d + evidenceScore * 0.5d);
    }

    private boolean isSectionCovered(String sectionBody) {
        if (sectionBody == null) return false;
        String body = sectionBody.trim();
        if (body.isEmpty()) return false;
        // 无证据来源的条目不计入覆盖率
        return body.contains("src:") || body.contains("cfg:") || body.contains("doc:");
    }

    private String extractSection(String md, String sectionTitle) {
        if (md == null || md.isEmpty()) return "";
        String marker = "## " + sectionTitle;
        int start = md.indexOf(marker);
        if (start < 0) return "";
        int contentStart = start + marker.length();
        int next = md.indexOf("\n## ", contentStart);
        if (next < 0) next = md.length();
        return md.substring(contentStart, next).trim();
    }

    private String replaceSection(String md, String sectionTitle, String newBody) {
        String marker = "## " + sectionTitle;
        int start = md.indexOf(marker);
        if (start < 0) {
            return md + "\n\n" + marker + "\n\n" + nullSafe(newBody).trim() + "\n";
        }
        int contentStart = start + marker.length();
        int next = md.indexOf("\n## ", contentStart);
        if (next < 0) next = md.length();
        return md.substring(0, contentStart) + "\n\n" + nullSafe(newBody).trim() + "\n" + md.substring(next);
    }

    private String nullSafe(String value) {
        return value == null ? "" : value;
    }

    private static class BuildResult {
        private Path mdFile;
        private String mdContent;
        private double sectionCoverage;
        private int totalSections;
        private int convergedSections;
        private int iterationRounds;
        private String sectionStatesJson;
        private String qualityStatus = "COMPLETE";
        private List<String> validationIssues = new ArrayList<>();

        private boolean recoverableError = false;

        static BuildResult failed() { return new BuildResult(); }

        static BuildResult recoverableFailure() {
            BuildResult r = new BuildResult();
            r.recoverableError = true;
            return r;
        }

        static BuildResult success(Path mdFile, String mdContent) {
            BuildResult r = new BuildResult();
            r.mdFile = mdFile;
            r.mdContent = mdContent;
            return r;
        }

        boolean isRecoverableError() { return recoverableError; }

        Path getMdFile() { return mdFile; }
        String getMdContent() { return mdContent; }
        double getSectionCoverage() { return sectionCoverage; }
        int getTotalSections() { return totalSections; }
        int getConvergedSections() { return convergedSections; }
        int getIterationRounds() { return iterationRounds; }
        String getSectionStatesJson() { return sectionStatesJson == null ? "" : sectionStatesJson; }
        String getQualityStatus() { return qualityStatus; }
        List<String> getValidationIssues() { return validationIssues; }
    }

    private static class IterativeResult {
        private String mdContent;
        private double sectionCoverage;
        private int totalSections;
        private int convergedSections;
        private int iterationRounds;
        private String sectionStatesJson;
        private String qualityStatus = "COMPLETE";
        private List<String> validationIssues = new ArrayList<>();
    }

    /** 构建断点状态（已迁移为 rag_build_checkpoint 表） */
    public static class RagCheckpoint {
        public List<Integer> completedRounds = new ArrayList<>();
        public String cumulativeSummary = "";
        public String projectScale = "SMALL";
        public int failedAtRound = -1;
        public String errorCode = "";
        public long timestamp = System.currentTimeMillis();
    }

    /** 可恢复错误（余额不足/网络超时），触发检查点保存 */
    private static class RecoverableRagException extends RuntimeException {
        final RagErrorType errorType;
        final int failedAtRound;
        RecoverableRagException(RagErrorType errorType, int failedAtRound) {
            super(errorType.name());
            this.errorType = errorType;
            this.failedAtRound = failedAtRound;
        }
    }

    // ── 检查点服务 ────────────────────────────────────────────────────────────

    private void saveCheckpoint(Long projectId, RagCheckpoint cp) {
        try {
            RagBuildCheckpoint row = ragBuildCheckpointRepository.findByProjectId(projectId)
                    .orElse(new RagBuildCheckpoint());
            row.setProjectId(projectId);
            row.setCompletedRoundsJson(JSON.toJSONString(cp.completedRounds == null ? Collections.emptyList() : cp.completedRounds));
            row.setCumulativeSummary(cp.cumulativeSummary == null ? "" : cp.cumulativeSummary);
            row.setProjectScale(cp.projectScale == null ? "SMALL" : cp.projectScale);
            row.setFailedAtRound(cp.failedAtRound);
            row.setErrorCode(cp.errorCode == null ? "" : cp.errorCode);
            row.setCheckpointTime(cp.timestamp > 0 ? cp.timestamp : System.currentTimeMillis());
            ragBuildCheckpointRepository.save(row);
            // 兼容迁移：新表写入成功后清理旧 env 键，避免双写与串用
            deleteEnvVariable(LEGACY_CHECKPOINT_KEY_PREFIX + projectId);
        } catch (Exception e) {
            log.warn("保存检查点失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    public RagCheckpoint loadCheckpoint(Long projectId) {
        try {
            Optional<RagBuildCheckpoint> opt = ragBuildCheckpointRepository.findByProjectId(projectId);
            if (!opt.isPresent()) {
                RagCheckpoint legacy = loadLegacyCheckpointFromEnv(projectId);
                if (legacy != null) {
                    saveCheckpoint(projectId, legacy);
                    return legacy;
                }
                return null;
            }
            RagBuildCheckpoint row = opt.get();
            RagCheckpoint cp = new RagCheckpoint();
            JSONArray rounds = JSON.parseArray(row.getCompletedRoundsJson());
            if (rounds != null) {
                for (int i = 0; i < rounds.size(); i++) cp.completedRounds.add(rounds.getIntValue(i));
            }
            cp.cumulativeSummary = row.getCumulativeSummary();
            if (cp.cumulativeSummary == null) cp.cumulativeSummary = "";
            cp.projectScale = row.getProjectScale();
            if (cp.projectScale == null) cp.projectScale = "SMALL";
            cp.failedAtRound = row.getFailedAtRound() == null ? -1 : row.getFailedAtRound();
            cp.errorCode = row.getErrorCode();
            if (cp.errorCode == null) cp.errorCode = "";
            cp.timestamp = row.getCheckpointTime() == null ? 0L : row.getCheckpointTime();
            if (System.currentTimeMillis() - cp.timestamp > CHECKPOINT_EXPIRY_MS) {
                log.info("检查点已过期(>24h) projectId={}", projectId);
                clearCheckpoint(projectId);
                return null;
            }
            return cp;
        } catch (Exception e) {
            log.warn("加载检查点失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    public void clearCheckpoint(Long projectId) {
        ragBuildCheckpointRepository.deleteByProjectId(projectId);
        // 兼容清理：删除历史 env 键
        deleteEnvVariable(LEGACY_CHECKPOINT_KEY_PREFIX + projectId);
    }

    private RagCheckpoint loadLegacyCheckpointFromEnv(Long projectId) {
        String json = getEnvValue(LEGACY_CHECKPOINT_KEY_PREFIX + projectId, null);
        if (json == null || json.trim().isEmpty()) return null;
        try {
            JSONObject obj = JSON.parseObject(json);
            if (obj == null) return null;
            RagCheckpoint cp = new RagCheckpoint();
            JSONArray rounds = obj.getJSONArray("completedRounds");
            if (rounds != null) {
                for (int i = 0; i < rounds.size(); i++) {
                    cp.completedRounds.add(rounds.getIntValue(i));
                }
            }
            cp.cumulativeSummary = obj.getString("cumulativeSummary");
            if (cp.cumulativeSummary == null) cp.cumulativeSummary = "";
            cp.projectScale = obj.getString("projectScale");
            if (cp.projectScale == null) cp.projectScale = "SMALL";
            cp.failedAtRound = obj.getIntValue("failedAtRound");
            cp.errorCode = obj.getString("errorCode");
            if (cp.errorCode == null) cp.errorCode = "";
            long ts = obj.getLongValue("timestamp");
            cp.timestamp = ts > 0 ? ts : System.currentTimeMillis();
            log.info("检测到旧 checkpoint，已触发迁移 projectId={}", projectId);
            return cp;
        } catch (Exception e) {
            log.warn("读取旧 checkpoint 失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    // ── MD Ready 标记（两阶段分离） ────────────────────────────────────────────

    private void setMdReady(Long projectId) {
        saveProjectMdReady(projectId, true);
    }

    public void clearMdReady(Long projectId) {
        saveProjectMdReady(projectId, false);
    }

    public boolean isMdReady(Long projectId) {
        if (!readProjectMdReady(projectId)) return false;
        Path mdFile = Paths.get(uploadFilePath, "kb", "kb-" + projectId + ".md");
        return mdFile.toFile().exists();
    }

    private String readMdFromDisk(Long projectId) {
        Path mdFile = Paths.get(uploadFilePath, "kb", "kb-" + projectId + ".md");
        if (!mdFile.toFile().exists()) return null;
        try {
            return new String(Files.readAllBytes(mdFile), StandardCharsets.UTF_8);
        } catch (Exception e) {
            log.warn("读取磁盘 MD 文件失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    public Map<String, Object> getCreatePreview(Long projectId, String projectName) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        CreateOverrides pending = loadPersistedCreateConfig(projectId);
        Map<String, Object> processRule = pending != null ? pending.getProcessRule() : null;
        // 创建前只返回配置，不返回知识库文本；文本由后续轮询构建流程生成。
        result.put("text", "");
        Map<String, Object> normalizedRule = normalizeProcessRule(processRule);
        result.put("processRule", normalizedRule);
        result.put("retrievalModel", extractRetrievalModelConfig(normalizedRule));
        result.put("indexingTechnique", pending != null ? pending.getIndexingTechnique() : "high_quality");
        result.put("embeddingModel", pending != null ? pending.getEmbeddingModel() : "");
        result.put("embeddingProvider", pending != null ? pending.getEmbeddingProvider() : "");
        return result;
    }

    public void savePendingCreateConfig(Long projectId, String projectName, String text,
                                        String indexingTechnique, String embeddingModel, String embeddingProvider,
                                        Map<String, Object> processRule) {
        Map<String, Object> normalizedRule = normalizeProcessRule(processRule);
        CreateOverrides overrides = new CreateOverrides(
                projectName == null ? "" : projectName,
                text == null ? "" : text,
                normalizeIndexingTechnique(indexingTechnique),
                normalizeEmbeddingValue(embeddingModel),
                normalizeEmbeddingValue(embeddingProvider),
                normalizedRule
        );
        try {
            RagKbCreateConfig row = ragKbCreateConfigRepository.findByProjectId(projectId).orElse(new RagKbCreateConfig());
            row.setProjectId(projectId);
            row.setProjectName(overrides.getProjectName());
            row.setText(overrides.getText());
            row.setIndexingTechnique(overrides.getIndexingTechnique());
            row.setEmbeddingModel(overrides.getEmbeddingModel());
            row.setEmbeddingProvider(overrides.getEmbeddingProvider());
            row.setProcessRuleJson(JSON.toJSONString(overrides.getProcessRule()));
            row.setLastUsedAt(new Date());
            ragKbCreateConfigRepository.save(row);
            log.info("保存创建配置(持久化) projectId={} textLength={} indexingTechnique={} embeddingModel={} processRuleKeys={}",
                    projectId, overrides.getText().length(), overrides.getIndexingTechnique(),
                    overrides.getEmbeddingModel(), normalizedRule.keySet());
        } catch (Exception e) {
            log.warn("保存创建配置失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private CreateOverrides consumePendingCreateConfig(Long projectId) {
        return loadPersistedCreateConfig(projectId);
    }

    private CreateOverrides loadPersistedCreateConfig(Long projectId) {
        if (projectId == null) return null;
        try {
            RagKbCreateConfig row = ragKbCreateConfigRepository.findByProjectId(projectId).orElse(null);
            if (row == null) return null;
            Map<String, Object> processRule = normalizeProcessRule(parseProcessRule(row.getProcessRuleJson()));
            return new CreateOverrides(
                    row.getProjectName() == null ? "" : row.getProjectName(),
                    row.getText() == null ? "" : row.getText(),
                    normalizeIndexingTechnique(row.getIndexingTechnique()),
                    normalizeEmbeddingValue(row.getEmbeddingModel()),
                    normalizeEmbeddingValue(row.getEmbeddingProvider()),
                    processRule
            );
        } catch (Exception e) {
            log.warn("读取创建配置失败 projectId={} err={}", projectId, e.getMessage());
            return null;
        }
    }

    private Map<String, Object> parseProcessRule(String processRuleJson) {
        if (processRuleJson == null || processRuleJson.trim().isEmpty()) {
            return new LinkedHashMap<String, Object>();
        }
        try {
            JSONObject obj = JSON.parseObject(processRuleJson);
            if (obj == null) return new LinkedHashMap<String, Object>();
            return new LinkedHashMap<String, Object>(obj);
        } catch (Exception e) {
            log.warn("解析 process_rule_json 失败: {}", e.getMessage());
            return new LinkedHashMap<String, Object>();
        }
    }

    private Map<String, Object> normalizeProcessRule(Map<String, Object> processRule) {
        Map<String, Object> normalized = new LinkedHashMap<String, Object>();
        if (processRule != null) {
            normalized.putAll(processRule);
        }
        Object mode = normalized.get("mode");
        if (!(mode instanceof String) || ((String) mode).trim().isEmpty()) {
            normalized.put("mode", "automatic");
        }
        return normalized;
    }

    /** Dify KnowledgeConfig.process_rule 仅含分段/清洗，不含 retrieval_model。 */
    @SuppressWarnings("unchecked")
    private Map<String, Object> extractProcessRuleForDify(Map<String, Object> processRule) {
        Map<String, Object> copy = new LinkedHashMap<String, Object>(normalizeProcessRule(processRule));
        copy.remove("retrieval_model");
        Object rulesObj = copy.get("rules");
        if (rulesObj instanceof Map) {
            Map<String, Object> rules = new LinkedHashMap<String, Object>((Map<String, Object>) rulesObj);
            rules.remove("retrieval_model");
            copy.put("rules", rules);
        }
        return copy;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> extractRetrievalModelConfig(Map<String, Object> processRule) {
        if (processRule == null) return null;
        Object top = processRule.get("retrieval_model");
        if (top instanceof Map) {
            return new LinkedHashMap<String, Object>((Map<String, Object>) top);
        }
        Object rulesObj = processRule.get("rules");
        if (rulesObj instanceof Map) {
            Object nested = ((Map<String, Object>) rulesObj).get("retrieval_model");
            if (nested instanceof Map) {
                return new LinkedHashMap<String, Object>((Map<String, Object>) nested);
            }
        }
        return null;
    }

    /**
     * 按 Dify KnowledgeConfig.retrieval_model 结构构建检索配置（与控制台「混合检索 + 权重」一致）。
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> buildDifyRetrievalModel(Map<String, Object> raw, CreateOverrides overrides) {
        String searchMethod = "hybrid_search";
        int topK = 3;
        boolean scoreThresholdEnabled = false;
        double scoreThreshold = 0.5;
        boolean rerankingEnable = true;
        String rerankingMode = "weighted_score";
        double vectorWeight = 0.7;
        String embeddingModel = "";
        String embeddingProvider = "";
        String rerankModel = "";
        String rerankProvider = "";

        if (raw != null) {
            String sm = trimToNull(String.valueOf(raw.getOrDefault("search_method", "")));
            if (sm != null && !sm.isEmpty()) searchMethod = sm;
            Object topKObj = raw.get("top_k");
            if (topKObj instanceof Number) topK = Math.max(1, Math.min(20, ((Number) topKObj).intValue()));
            Object ste = raw.get("score_threshold_enabled");
            if (ste instanceof Boolean) scoreThresholdEnabled = (Boolean) ste;
            Object st = raw.get("score_threshold");
            if (st instanceof Number) scoreThreshold = ((Number) st).doubleValue();
            Object re = raw.get("reranking_enable");
            if (re instanceof Boolean) rerankingEnable = (Boolean) re;
            String rm = trimToNull(String.valueOf(raw.getOrDefault("reranking_mode", "")));
            if (rm != null && !rm.isEmpty()) rerankingMode = rm;
            Object weightsObj = raw.get("weights");
            if (weightsObj instanceof Map) {
                Map<String, Object> weights = (Map<String, Object>) weightsObj;
                Object vs = weights.get("vector_setting");
                if (vs instanceof Map) {
                    Object vw = ((Map<String, Object>) vs).get("vector_weight");
                    if (vw instanceof Number) vectorWeight = ((Number) vw).doubleValue();
                    embeddingModel = trimToNull(String.valueOf(((Map<String, Object>) vs).getOrDefault("embedding_model_name", "")));
                    embeddingProvider = trimToNull(String.valueOf(((Map<String, Object>) vs).getOrDefault("embedding_provider_name", "")));
                }
            }
            Object rr = raw.get("reranking_model");
            if (rr instanceof Map) {
                Map<String, Object> rrMap = (Map<String, Object>) rr;
                rerankModel = trimToNull(String.valueOf(rrMap.getOrDefault("reranking_model_name", "")));
                rerankProvider = trimToNull(String.valueOf(rrMap.getOrDefault("reranking_provider_name", "")));
            }
        }

        if (overrides != null) {
            if (embeddingModel == null || embeddingModel.isEmpty()) {
                embeddingModel = normalizeEmbeddingValue(overrides.getEmbeddingModel());
            }
            if (embeddingProvider == null || embeddingProvider.isEmpty()) {
                embeddingProvider = normalizeEmbeddingValue(overrides.getEmbeddingProvider());
            }
        }
        if (embeddingModel == null || embeddingModel.isEmpty()) {
            embeddingModel = normalizeEmbeddingValue(getEnvValue("DIFY_EMBEDDING_MODEL", ""));
        }
        if (embeddingProvider == null || embeddingProvider.isEmpty()) {
            embeddingProvider = normalizeEmbeddingValue(getEnvValue("DIFY_EMBEDDING_PROVIDER", ""));
        }

        vectorWeight = Math.max(0d, Math.min(1d, vectorWeight));
        double keywordWeight = Math.max(0d, Math.min(1d, 1d - vectorWeight));

        Map<String, Object> model = new LinkedHashMap<String, Object>();
        model.put("search_method", searchMethod);
        model.put("top_k", topK);
        model.put("score_threshold_enabled", scoreThresholdEnabled);
        model.put("score_threshold", scoreThreshold);

        if ("hybrid_search".equals(searchMethod)) {
            model.put("reranking_enable", rerankingEnable);
            model.put("reranking_mode", rerankingMode);
            if ("weighted_score".equals(rerankingMode)) {
                Map<String, Object> vectorSetting = new LinkedHashMap<String, Object>();
                vectorSetting.put("vector_weight", vectorWeight);
                if (embeddingModel != null && !embeddingModel.isEmpty()) {
                    vectorSetting.put("embedding_model_name", embeddingModel);
                }
                if (embeddingProvider != null && !embeddingProvider.isEmpty()) {
                    vectorSetting.put("embedding_provider_name", embeddingProvider);
                }
                Map<String, Object> keywordSetting = new LinkedHashMap<String, Object>();
                keywordSetting.put("keyword_weight", keywordWeight);
                Map<String, Object> weights = new LinkedHashMap<String, Object>();
                weights.put("weight_type", "customized");
                weights.put("vector_setting", vectorSetting);
                weights.put("keyword_setting", keywordSetting);
                model.put("weights", weights);
            } else if ("reranking_model".equals(rerankingMode)) {
                if (rerankModel != null && !rerankModel.isEmpty() && rerankProvider != null && !rerankProvider.isEmpty()) {
                    Map<String, Object> rerankingModel = new LinkedHashMap<String, Object>();
                    rerankingModel.put("reranking_model_name", rerankModel);
                    rerankingModel.put("reranking_provider_name", rerankProvider);
                    model.put("reranking_model", rerankingModel);
                }
            }
        } else if ("semantic_search".equals(searchMethod) || "full_text_search".equals(searchMethod)) {
            model.put("reranking_enable", rerankingEnable);
            if (rerankingEnable && rerankModel != null && !rerankModel.isEmpty()
                    && rerankProvider != null && !rerankProvider.isEmpty()) {
                Map<String, Object> rerankingModel = new LinkedHashMap<String, Object>();
                rerankingModel.put("reranking_model_name", rerankModel);
                rerankingModel.put("reranking_provider_name", rerankProvider);
                model.put("reranking_model", rerankingModel);
            }
        }
        return model;
    }

    private void applyDatasetRetrievalModel(String baseUrl, ConsoleAuth ca, String datasetId,
                                            Map<String, Object> retrievalModel) {
        if (datasetId == null || datasetId.trim().isEmpty() || ca == null || retrievalModel == null || retrievalModel.isEmpty()) {
            return;
        }
        try {
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("retrieval_model", retrievalModel);
            JSONObject resp = patchCa(baseUrl + "/console/api/datasets/" + datasetId.trim(), ca, body);
            String err = extractDifyErrorMessage(resp);
            if (err != null && !err.isEmpty()) {
                log.warn("更新 Dify 知识库检索配置失败 datasetId={} err={}", datasetId, err);
            } else {
                log.info("已同步 Dify 知识库检索配置 datasetId={} searchMethod={} topK={}",
                        datasetId, retrievalModel.get("search_method"), retrievalModel.get("top_k"));
            }
        } catch (Exception e) {
            log.warn("更新 Dify 知识库检索配置异常 datasetId={}: {}", datasetId, e.getMessage());
        }
    }

    private String normalizeIndexingTechnique(String indexingTechnique) {
        String v = indexingTechnique == null ? "" : indexingTechnique.trim().toLowerCase(Locale.ROOT);
        if ("economy".equals(v)) return "economy";
        return "high_quality";
    }

    private String normalizeEmbeddingValue(String v) {
        return v == null ? "" : v.trim();
    }

    // ── Dify Dataset 文本上传 ─────────────────────────────────────────────────

    private UploadDocumentResult uploadTextDocument(String baseUrl, ConsoleAuth ca,
                                       String datasetId, String docName, String text,
                                       String indexingTechnique, Map<String, Object> customProcessRule,
                                       CreateOverrides overrides,
                                       ProgressListener progress) {
        try {
            String fileId = uploadDatasetFile(baseUrl, ca, docName, text);
            if (fileId == null || fileId.isEmpty()) {
                log.error("Dify 文件上传失败，无法创建文档 datasetId={} docName={}", datasetId, docName);
                if (progress != null) {
                    Map<String, Object> error = new LinkedHashMap<String, Object>();
                    error.put("phase", "uploading");
                    error.put("errorCode", "UPLOAD_MD_FAILED");
                    error.put("message", "Dify 文件上传失败，无法创建知识库文档");
                    progress.send("error", error);
                }
                return UploadDocumentResult.failed("UPLOAD_MD_FAILED", "Dify 文件上传失败，无法创建知识库文档");
            }

            String safeIndexingTechnique = normalizeIndexingTechnique(indexingTechnique);
            Map<String, Object> processRule = normalizeProcessRule(customProcessRule);
            Map<String, Object> processRuleForDify = extractProcessRuleForDify(processRule);
            Map<String, Object> retrievalModel = buildDifyRetrievalModel(extractRetrievalModelConfig(processRule), overrides);
            if (progress != null) {
                progress.status("uploading", "正在上传文档到知识库");
            }

            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("name", docName);
            body.put("indexing_technique", safeIndexingTechnique);
            body.put("doc_form", "text_model");
            body.put("doc_language", "Chinese");
            body.put("process_rule", processRuleForDify);
            body.put("retrieval_model", retrievalModel);
            injectEmbeddingModel(body, overrides);
            Map<String, Object> fileInfo = new LinkedHashMap<String, Object>();
            fileInfo.put("file_ids", Collections.singletonList(fileId));
            Map<String, Object> infoList = new LinkedHashMap<String, Object>();
            infoList.put("data_source_type", "upload_file");
            infoList.put("file_info_list", fileInfo);
            Map<String, Object> dataSource = new LinkedHashMap<String, Object>();
            dataSource.put("info_list", infoList);
            body.put("data_source", dataSource);

            // 知识库文档创建使用 console token + /console/api/datasets/{id}/documents
            JSONObject resp = postCa(
                    baseUrl + "/console/api/datasets/" + datasetId + "/documents",
                    ca, body);
            if (resp == null) return null;

            // 兼容不同 Dify 版本：document.id / data.document.id / 顶层 id
            String docId = extractDocumentId(resp);
            if (docId == null || docId.isEmpty()) {
                log.warn("Dify 文档创建响应缺少 document.id，datasetId={}, resp={}", datasetId, resp.toJSONString());
            }
            applyDatasetRetrievalModel(baseUrl, ca, datasetId, retrievalModel);
            return UploadDocumentResult.success(docId);
        } catch (Exception e) {
            log.error("上传文档到 Dify 失败 datasetId={}: {}", datasetId, e.getMessage());
            if (progress != null) {
                Map<String, Object> error = new LinkedHashMap<String, Object>();
                error.put("phase", "uploading");
                error.put("errorCode", "UPLOAD_MD_FAILED");
                error.put("message", "上传文档到 Dify 失败: " + e.getMessage());
                progress.send("error", error);
            }
            return UploadDocumentResult.failed("UPLOAD_MD_FAILED", "上传文档到 Dify 失败: " + e.getMessage());
        }
    }

    private Map<String, Object> buildUploadFileDataSource(String fileId) {
        Map<String, Object> fileInfo = new LinkedHashMap<String, Object>();
        fileInfo.put("file_ids", Collections.singletonList(fileId));
        Map<String, Object> infoList = new LinkedHashMap<String, Object>();
        infoList.put("data_source_type", "upload_file");
        infoList.put("file_info_list", fileInfo);
        Map<String, Object> dataSource = new LinkedHashMap<String, Object>();
        dataSource.put("info_list", infoList);
        return dataSource;
    }

    private String uploadDatasetFile(String baseUrl, ConsoleAuth ca, String fileName, String content) {
        try {
            byte[] fileBytes = content == null ? new byte[0] : content.getBytes(StandardCharsets.UTF_8);
            JSONObject resp = postMultipartFileCa(
                    baseUrl + "/console/api/files/upload?source=datasets",
                    ca,
                    fileName,
                    fileBytes,
                    "text/markdown; charset=UTF-8");
            if (resp == null) {
                return null;
            }
            String fileId = trimToNull(resp.getString("id"));
            if (fileId != null) {
                return fileId;
            }
            JSONObject data = resp.getJSONObject("data");
            if (data != null) {
                fileId = trimToNull(data.getString("id"));
                if (fileId != null) {
                    return fileId;
                }
                fileId = trimToNull(data.getString("file_id"));
                if (fileId != null) {
                    return fileId;
                }
            }
            fileId = trimToNull(resp.getString("file_id"));
            if (fileId != null) {
                return fileId;
            }
            log.warn("Dify 文件上传响应缺少 fileId resp={}", resp.toJSONString());
            return null;
        } catch (Exception e) {
            log.error("Dify 文件上传失败 fileName={}: {}", fileName, e.getMessage());
            return null;
        }
    }

    // ── HTTP 工具 ─────────────────────────────────────────────────────────────

    private JSONObject post(String url, String apiKey, Map<String, Object> body) {
        try {
            HttpURLConnection conn = openConn(url, apiKey, "POST");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8));
            }
            return readResponse(conn);
        } catch (Exception e) {
            log.error("Dify POST 失败 url={}: {}", url, e.getMessage());
            return null;
        }
    }

    private JSONObject get(String url, String apiKey) {
        try {
            HttpURLConnection conn = openConn(url, apiKey, "GET");
            return readResponse(conn);
        } catch (Exception e) {
            log.error("Dify GET 失败 url={}: {}", url, e.getMessage());
            return null;
        }
    }

    private boolean delete(String url, String apiKey) {
        try {
            HttpURLConnection conn = openConn(url, apiKey, "DELETE");
            int code = conn.getResponseCode();
            return code == 200 || code == 204;
        } catch (Exception e) {
            log.error("Dify DELETE 失败 url={}: {}", url, e.getMessage());
            return false;
        }
    }

    private HttpURLConnection openConn(String urlStr, String apiKey, String method) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod(method);
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("Authorization", "Bearer " + apiKey);
        conn.setConnectTimeout(getDifyConnectTimeoutMs());
        conn.setReadTimeout(getDifyReadTimeoutMs());
        if ("POST".equals(method) || "PATCH".equals(method)) conn.setDoOutput(true);
        return conn;
    }

    private JSONObject readResponse(HttpURLConnection conn) throws IOException {
        int code = conn.getResponseCode();
        InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
        if (is == null) return null;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            String body = sb.toString();
            if (!body.isEmpty() && (body.startsWith("{") || body.startsWith("[")))
                return body.startsWith("{") ? JSON.parseObject(body) : null;
        }
        return null;
    }

    private String getDifyBaseUrl() {
        String url = getEnvValue("DIFY_API_URL", DEFAULT_DIFY_BASE + "/v1/chat-messages");
        int idx = url.indexOf("/v1/");
        return idx > 0 ? url.substring(0, idx) : DEFAULT_DIFY_BASE;
    }

    // ── env_variables 工具 ────────────────────────────────────────────────────

    /** 将 RAG 构建轮次写入 ai_chat_messages（scene=rag_build，与漏洞审计隔离）。 */
    private void saveRagRoundMessage(Long projectId, String role, String content) {
        if (content == null || content.trim().isEmpty()) return;
        try {
            AiChatSession session = ragChatSession.get();
            if (session == null) {
                long systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
                session = aiChatSessionService.resolveOrCreate(
                        null, systemId, projectId, AiAuditRuntimeCacheService.SCENE_RAG_BUILD);
            }
            String category = "user".equals(role) ? "prompt" : "response";
            aiChatSessionService.persistMessage(session, role, category, content, null);
        } catch (Exception e) {
            log.warn("保存 RAG 轮次消息失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private String getEnvValue(String varName, String defaultValue) {
        try {
            EnvVariable ev = envVariableRepository.findByVarName(varName).orElse(null);
            if (ev != null && ev.isEnabled() && ev.getVarValue() != null && !ev.getVarValue().isEmpty()) {
                return ev.getVarValue();
            }
        } catch (Exception e) {
            log.warn("读取环境变量 {} 失败: {}", varName, e.getMessage());
        }
        return defaultValue;
    }

    private String getDatasetIdForProject(Long projectId) {
        if (projectId == null) return null;
        try {
            Project project = projectRepository.findById(projectId).orElse(null);
            return project == null ? null : trimToNull(project.getRagDatasetId());
        } catch (Exception e) {
            log.warn("读取项目级知识库ID失败 projectId={} err={}", projectId, e.getMessage());
            return null;
        }
    }

    private void saveDatasetIdForProject(Long projectId, String datasetId) {
        if (projectId == null || datasetId == null || datasetId.trim().isEmpty()) return;
        String normalized = datasetId.trim();
        try {
            Project project = projectRepository.findById(projectId).orElse(null);
            if (project == null) return;
            if (!normalized.equals(trimToNull(project.getRagDatasetId()))) {
                project.setRagDatasetId(normalized);
                projectRepository.save(project);
            }
        } catch (Exception e) {
            log.warn("保存项目级知识库ID失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private void deleteDatasetIdForProject(Long projectId, String deletedDatasetId) {
        if (projectId == null) return;
        try {
            Project project = projectRepository.findById(projectId).orElse(null);
            if (project == null) return;
            String current = trimToNull(project.getRagDatasetId());
            String deleted = trimToNull(deletedDatasetId);
            if (deleted == null || current == null || deleted.equals(current)) {
                project.setRagDatasetId(null);
                projectRepository.save(project);
            }
        } catch (Exception e) {
            log.warn("删除项目级知识库ID失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private String getDifyApiKeyForProject(Long projectId) {
        String current = "";
        if (projectId != null && projectId > 0) {
            Project p = projectRepository.findById(projectId).orElse(null);
            current = p != null && p.getDifyApiKey() != null ? p.getDifyApiKey().trim() : "";
        }
        String refreshed = refreshDifyApiKeyByConsoleLogin(projectId, current);
        return (refreshed == null || refreshed.trim().isEmpty()) ? current : refreshed.trim();
    }

    private String resolveScopedDifyApiKey() {
        Long scopedProjectId = ragProjectContext.get();
        if (scopedProjectId != null && scopedProjectId > 0) {
            String projectKey = getDifyApiKeyForProject(scopedProjectId);
            if (projectKey != null && !projectKey.trim().isEmpty()) {
                return projectKey.trim();
            }
            // 工作流尚未同步：RAG 建库阶段使用 RAG 模型专用 Key
            return resolveRagBuildFallbackApiKey();
        }
        return getEnvValue("DIFY_API_KEY", "");
    }

    /** RAG 建库阶段（工作流未创建前）使用的 Dify Key */
    private String resolveRagBuildFallbackApiKey() {
        String ragModelKey = getEnvValue("DIFY_MODEL_API_KEY", "");
        if (ragModelKey != null && !ragModelKey.trim().isEmpty()) {
            return ragModelKey.trim();
        }
        return getEnvValue("DIFY_API_KEY", "");
    }

    /** 通过 Console 登录拉取工作流 API Key，仅写入 projects.dify_api_key */
    private String refreshDifyApiKeyByConsoleLogin(Long projectId, String fallbackKey) {
        String email = getEnvValue("Dify_Email", getEnvValue("DIFY_EMAIL", "")).trim();
        String username = getEnvValue("Dify_UserName", getEnvValue("DIFY_USERNAME", "")).trim();
        String password = getEnvValue("Dify_Password", getEnvValue("DIFY_PASSWORD", "")).trim();
        if (email.isEmpty() && username.contains("@")) {
            email = username;
        }
        if (email.isEmpty() || password.isEmpty()) {
            return fallbackKey;
        }
        String appId = getProjectDslAppId(projectId);
        if (appId.isEmpty()) {
            return fallbackKey;
        }
        ConsoleAuth auth = getConsoleAuth(projectId);
        if (auth == null) {
            return fallbackKey;
        }
        String token = fetchFirstAppApiKeyToken(getDifyBaseUrl(), auth, appId);
        if (token == null || token.trim().isEmpty()) {
            return fallbackKey;
        }
        saveProjectApiKey(projectId, token.trim());
        log.info("已通过 Dify Console 刷新并持久化工作流 API Key projectId={} appId={}", projectId, appId);
        return token.trim();
    }

    private String getProjectDslAppId(Long projectId) {
        if (projectId == null || projectId <= 0) return "";
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getDifyDslAppId() != null && !p.getDifyDslAppId().trim().isEmpty()) {
                return p.getDifyDslAppId().trim();
            }
            String legacy = getEnvValue("DIFY_DSL_APP_ID_PROJECT_" + projectId, "").trim();
            if (!legacy.isEmpty() && p != null) {
                p.setDifyDslAppId(legacy);
                projectRepository.save(p);
                deleteEnvVariable("DIFY_DSL_APP_ID_PROJECT_" + projectId);
                return legacy;
            }
        } catch (Exception e) {
            log.warn("读取项目 Dify AppId 失败 projectId={} err={}", projectId, e.getMessage());
        }
        return "";
    }

    private String getProjectDocId(Long projectId) {
        if (projectId == null || projectId <= 0) return null;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getDifyDocId() != null && !p.getDifyDocId().trim().isEmpty()) {
                return p.getDifyDocId().trim();
            }
            String legacy = getEnvValue("DIFY_DOC_ID_" + projectId, null);
            if (legacy != null && !legacy.trim().isEmpty() && p != null) {
                p.setDifyDocId(legacy.trim());
                projectRepository.save(p);
                deleteEnvVariable("DIFY_DOC_ID_" + projectId);
                return legacy.trim();
            }
        } catch (Exception e) {
            log.warn("读取项目 Dify 文档ID失败 projectId={} err={}", projectId, e.getMessage());
        }
        return null;
    }

    private void saveProjectDocId(Long projectId, String docId) {
        if (projectId == null || projectId <= 0 || docId == null || docId.trim().isEmpty()) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            p.setDifyDocId(docId.trim());
            projectRepository.save(p);
            deleteEnvVariable("DIFY_DOC_ID_" + projectId);
        } catch (Exception e) {
            log.warn("保存项目 Dify 文档ID失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private void clearProjectDocId(Long projectId) {
        if (projectId == null || projectId <= 0) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getDifyDocId() != null) {
                p.setDifyDocId(null);
                projectRepository.save(p);
            }
            deleteEnvVariable("DIFY_DOC_ID_" + projectId);
        } catch (Exception e) {
            log.warn("清理项目 Dify 文档ID失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private String getProjectSectionMeta(Long projectId) {
        if (projectId == null || projectId <= 0) return null;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getDifyKbSectionMeta() != null && !p.getDifyKbSectionMeta().trim().isEmpty()) {
                return p.getDifyKbSectionMeta();
            }
            String legacy = getEnvValue(SECTION_META_PREFIX + projectId, null);
            if (legacy != null && !legacy.trim().isEmpty() && p != null) {
                p.setDifyKbSectionMeta(legacy);
                projectRepository.save(p);
                deleteEnvVariable(SECTION_META_PREFIX + projectId);
                return legacy;
            }
        } catch (Exception e) {
            log.warn("读取项目章节状态失败 projectId={} err={}", projectId, e.getMessage());
        }
        return null;
    }

    private void saveProjectSectionMeta(Long projectId, String sectionMeta) {
        if (projectId == null || projectId <= 0) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            p.setDifyKbSectionMeta(sectionMeta);
            projectRepository.save(p);
            deleteEnvVariable(SECTION_META_PREFIX + projectId);
        } catch (Exception e) {
            log.warn("保存项目章节状态失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private void clearProjectSectionMeta(Long projectId) {
        if (projectId == null || projectId <= 0) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && p.getDifyKbSectionMeta() != null) {
                p.setDifyKbSectionMeta(null);
                projectRepository.save(p);
            }
            deleteEnvVariable(SECTION_META_PREFIX + projectId);
        } catch (Exception e) {
            log.warn("清理项目章节状态失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private void saveProjectMdReady(Long projectId, boolean ready) {
        if (projectId == null || projectId <= 0) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            p.setKbMdReady(ready);
            projectRepository.save(p);
            deleteEnvVariable(KB_MD_READY_PREFIX + projectId);
        } catch (Exception e) {
            log.warn("保存项目 MD ready 失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private boolean readProjectMdReady(Long projectId) {
        if (projectId == null || projectId <= 0) return false;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p != null && Boolean.TRUE.equals(p.getKbMdReady())) {
                return true;
            }
            String legacy = getEnvValue(KB_MD_READY_PREFIX + projectId, null);
            boolean ready = "true".equalsIgnoreCase(legacy);
            if (ready && p != null) {
                p.setKbMdReady(true);
                projectRepository.save(p);
                deleteEnvVariable(KB_MD_READY_PREFIX + projectId);
            }
            return ready;
        } catch (Exception e) {
            log.warn("读取项目 MD ready 失败 projectId={} err={}", projectId, e.getMessage());
            return false;
        }
    }

    private void saveProjectApiKey(Long projectId, String apiToken) {
        if (projectId == null || projectId <= 0 || apiToken == null || apiToken.trim().isEmpty()) return;
        try {
            Project p = projectRepository.findById(projectId).orElse(null);
            if (p == null) return;
            String normalized = apiToken.trim();
            if (!normalized.equals(trimToNull(p.getDifyApiKey()))) {
                p.setDifyApiKey(normalized);
                projectRepository.save(p);
            }
        } catch (Exception e) {
            log.warn("保存项目 Dify API Key 失败 projectId={} err={}", projectId, e.getMessage());
        }
    }

    private ConsoleAuth loginConsoleAuth(String baseUrl, String email, String password) {
        String endpoint = baseUrl + "/console/api/login";
        String encodedPassword = Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8));
        ConsoleAuth auth = loginConsoleAuthOnce(endpoint, email, encodedPassword);
        if (auth != null) return auth;
        return loginConsoleAuthOnce(endpoint, email, password);
    }

    private ConsoleAuth loginConsoleAuthOnce(String endpoint, String email, String passwordValue) {
        try {
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("email", email);
            body.put("password", passwordValue);
            body.put("remember_me", false);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8));
            }
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                return null;
            }
            String raw = readBody(conn.getInputStream());
            JSONObject resp = (raw == null || raw.isEmpty()) ? new JSONObject() : JSON.parseObject(raw);
            String accessToken = firstNonBlank(
                    resp.getString("access_token"),
                    resp.getString("token"),
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("access_token") : null,
                    resp.getJSONObject("data") != null ? resp.getJSONObject("data").getString("token") : null
            );
            String cookieHeader = buildCookieHeader(conn.getHeaderFields());
            if ((accessToken == null || accessToken.isEmpty()) && cookieHeader != null) {
                accessToken = extractCookieValue(cookieHeader, "access_token");
            }
            if ((accessToken == null || accessToken.isEmpty()) && (cookieHeader == null || cookieHeader.isEmpty())) {
                return null;
            }
            ConsoleAuth auth = new ConsoleAuth();
            auth.authorization = (accessToken == null || accessToken.isEmpty()) ? null : ("Bearer " + accessToken);
            auth.cookie = cookieHeader;
            auth.csrfToken = extractCookieValue(cookieHeader, "csrf_token");
            return auth;
        } catch (Exception e) {
            return null;
        }
    }

    private String fetchFirstAppApiKeyToken(String baseUrl, ConsoleAuth auth, String appId) {
        try {
            String endpoint = baseUrl + "/console/api/apps/" + appId + "/api-keys";
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(10000);
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                return "";
            }
            String raw = readBody(conn.getInputStream());
            if (raw == null || raw.isEmpty()) return "";
            JSONObject resp = JSON.parseObject(raw);
            JSONArray data = resp.getJSONArray("data");
            if (data == null || data.isEmpty()) return "";
            JSONObject first = data.getJSONObject(0);
            return first == null ? "" : first.getString("token");
        } catch (Exception e) {
            return "";
        }
    }

    private String readBody(InputStream inputStream) {
        if (inputStream == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private String buildCookieHeader(Map<String, List<String>> headerFields) {
        if (headerFields == null || headerFields.isEmpty()) return null;
        List<String> all = new ArrayList<String>();
        for (Map.Entry<String, List<String>> entry : headerFields.entrySet()) {
            if (entry.getKey() == null || !"set-cookie".equalsIgnoreCase(entry.getKey()) || entry.getValue() == null) continue;
            for (String row : entry.getValue()) {
                if (row == null || row.isEmpty()) continue;
                String[] parts = row.split(";", 2);
                if (parts.length > 0 && parts[0].contains("=")) {
                    all.add(parts[0].trim());
                }
            }
        }
        return all.isEmpty() ? null : String.join("; ", all);
    }

    private String extractCookieValue(String cookieHeader, String key) {
        if (cookieHeader == null || cookieHeader.isEmpty() || key == null || key.isEmpty()) return "";
        String[] parts = cookieHeader.split(";");
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.startsWith(key + "=")) {
                String value = trimmed.substring((key + "=").length()).trim();
                return value.isEmpty() ? "" : value;
            }
        }
        return "";
    }

    private String firstNonBlank(String... values) {
        if (values == null) return "";
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return "";
    }

    private boolean getBooleanEnv(String varName, boolean defaultValue) {
        String raw = getEnvValue(varName, String.valueOf(defaultValue));
        if (raw == null) return defaultValue;
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        return "1".equals(normalized) || "true".equals(normalized) || "yes".equals(normalized) || "on".equals(normalized);
    }

    private int getIntEnv(String varName, int defaultValue) {
        String raw = getEnvValue(varName, String.valueOf(defaultValue));
        if (raw == null || raw.trim().isEmpty()) return defaultValue;
        try {
            int value = Integer.parseInt(raw.trim());
            return value > 0 ? value : defaultValue;
        } catch (Exception ignored) {
            return defaultValue;
        }
    }

    private int getDifyConnectTimeoutMs() {
        return getIntEnv("DIFY_CONNECT_TIMEOUT_MS", 10000);
    }

    private int getDifyReadTimeoutMs() {
        // 长文本 RAG 常超过 3 分钟，默认提高到 300s，支持通过 env 覆盖。
        return getIntEnv("DIFY_READ_TIMEOUT_MS", 300000);
    }

    private boolean isPunctuationChar(char c) {
        return c == '。' || c == '，' || c == '！' || c == '？'
                || c == '；' || c == '：' || c == ',' || c == '.'
                || c == ';' || c == ':' || c == '!' || c == '?'
                || c == '\n';
    }

    private String extractDatasetId(JSONObject resp) {
        if (resp == null) return null;
        String id = trimToNull(resp.getString("id"));
        if (id != null) return id;
        JSONObject data = resp.getJSONObject("data");
        if (data != null) {
            id = trimToNull(data.getString("id"));
            if (id != null) return id;
        }
        return null;
    }

    private String extractDocumentId(JSONObject resp) {
        if (resp == null) return null;
        String id = trimToNull(resp.getString("document_id"));
        if (id != null) return id;
        id = trimToNull(resp.getString("doc_id"));
        if (id != null) return id;
        JSONObject docObj = resp.getJSONObject("document");
        if (docObj != null) {
            id = trimToNull(docObj.getString("id"));
            if (id != null) return id;
        }
        JSONArray docs = resp.getJSONArray("documents");
        if (docs != null && !docs.isEmpty()) {
            JSONObject firstDoc = docs.getJSONObject(0);
            if (firstDoc != null) {
                id = trimToNull(firstDoc.getString("id"));
                if (id != null) return id;
            }
        }
        JSONArray documentIds = resp.getJSONArray("document_ids");
        if (documentIds != null && !documentIds.isEmpty()) {
            id = trimToNull(documentIds.getString(0));
            if (id != null) return id;
        }
        JSONObject data = resp.getJSONObject("data");
        if (data != null) {
            JSONObject dataDoc = data.getJSONObject("document");
            if (dataDoc != null) {
                id = trimToNull(dataDoc.getString("id"));
                if (id != null) return id;
            }
            JSONArray dataDocs = data.getJSONArray("documents");
            if (dataDocs != null && !dataDocs.isEmpty()) {
                JSONObject firstDoc = dataDocs.getJSONObject(0);
                if (firstDoc != null) {
                    id = trimToNull(firstDoc.getString("id"));
                    if (id != null) return id;
                }
            }
            id = trimToNull(data.getString("document_id"));
            if (id != null) return id;
            JSONArray dataDocumentIds = data.getJSONArray("document_ids");
            if (dataDocumentIds != null && !dataDocumentIds.isEmpty()) {
                id = trimToNull(dataDocumentIds.getString(0));
                if (id != null) return id;
            }
            id = trimToNull(data.getString("id"));
            if (id != null) return id;
        }
        id = extractDocumentIdFromNestedObject(resp);
        if (id != null) return id;
        return trimToNull(resp.getString("id"));
    }

    private String extractDocumentIdFromNestedObject(Object node) {
        if (node == null) return null;
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            Object documentNode = obj.get("document");
            if (documentNode instanceof JSONObject) {
                String id = trimToNull(((JSONObject) documentNode).getString("id"));
                if (id != null) return id;
            }
            Object documentsNode = obj.get("documents");
            if (documentsNode instanceof JSONArray) {
                JSONArray arr = (JSONArray) documentsNode;
                if (!arr.isEmpty() && arr.get(0) instanceof JSONObject) {
                    String id = trimToNull(((JSONObject) arr.get(0)).getString("id"));
                    if (id != null) return id;
                }
            }
            for (Object value : obj.values()) {
                String id = extractDocumentIdFromNestedObject(value);
                if (id != null) return id;
            }
            return null;
        }
        if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            for (Object item : arr) {
                String id = extractDocumentIdFromNestedObject(item);
                if (id != null) return id;
            }
        }
        return null;
    }

    private String extractDifyErrorMessage(JSONObject resp) {
        if (resp == null) return "";
        String code = trimToNull(resp.getString("code"));
        String msg = trimToNull(resp.getString("message"));
        if (msg == null) msg = trimToNull(resp.getString("error"));
        if (msg == null) {
            JSONObject data = resp.getJSONObject("data");
            if (data != null) {
                msg = trimToNull(data.getString("message"));
                if (msg == null) msg = trimToNull(data.getString("error"));
            }
        }
        if (msg == null) return "";
        return code == null ? msg : ("code=" + code + ", " + msg);
    }

    /**
     * 按项目解析 Dify Dataset：DB 绑定 → Dify 同名（kb-{projectId}.md，含多同名时择优）→ 新建；避免同一项目重复建库。
     */
    private DatasetResolution resolveProjectDatasetId(Long projectId, String baseUrl, ConsoleAuth ca,
                                                      Map<String, Object> datasetBody,
                                                      ProgressListener progress) {
        if (projectId == null || projectId <= 0 || ca == null) {
            return DatasetResolution.failed("projectId 或控制台登录态无效");
        }
        Object lock = projectDatasetLocks.computeIfAbsent(projectId, k -> new Object());
        synchronized (lock) {
            return resolveProjectDatasetIdLocked(projectId, baseUrl, ca, datasetBody, progress);
        }
    }

    private DatasetResolution resolveProjectDatasetIdLocked(Long projectId, String baseUrl, ConsoleAuth ca,
                                                            Map<String, Object> datasetBody,
                                                            ProgressListener progress) {
        String datasetName = buildDatasetNameFromMdFile(projectId);

        String storedId = getDatasetIdForProject(projectId);
        if (storedId != null && isDatasetAccessible(baseUrl, ca, storedId)) {
            log.info("复用项目已绑定知识库 projectId={} datasetId={}", projectId, storedId);
            return DatasetResolution.reused(storedId, "db");
        }
        if (storedId != null) {
            log.warn("项目绑定的知识库在 Dify 已不存在，将按名称重新查找 projectId={} datasetId={}", projectId, storedId);
        }

        String byName = findBestDatasetIdForProject(baseUrl, ca, projectId, storedId);
        if (byName != null) {
            saveDatasetIdForProject(projectId, byName);
            log.info("检测到 Dify 同名知识库，避免重复创建 projectId={} datasetId={} name={}", projectId, byName, datasetName);
            return DatasetResolution.reused(byName, "dify_name");
        }

        if (progress != null) {
            progress.status("uploading", "创建 Dify Dataset");
        }
        JSONObject datasetResp = createDatasetWithDuplicateRecovery(baseUrl, ca, datasetBody, projectId);
        String newId = extractDatasetId(datasetResp);
        if (newId == null) {
            return DatasetResolution.failed(extractDifyErrorMessage(datasetResp));
        }
        saveDatasetIdForProject(projectId, newId);
        return DatasetResolution.created(newId);
    }

    private boolean isDatasetAccessible(String baseUrl, ConsoleAuth ca, String datasetId) {
        if (datasetId == null || datasetId.trim().isEmpty() || ca == null) {
            return false;
        }
        JSONObject detail = getCa(baseUrl + "/console/api/datasets/" + datasetId.trim(), ca);
        return extractDatasetId(detail) != null;
    }

    private JSONObject createDatasetWithDuplicateRecovery(String baseUrl, ConsoleAuth ca,
                                                        Map<String, Object> datasetBody, Long projectId) {
        String datasetName = trimToNull(datasetBody == null ? null : String.valueOf(datasetBody.get("name")));
        if (projectId != null && projectId > 0) {
            String existingBeforeCreate = findBestDatasetIdForProject(baseUrl, ca, projectId, getDatasetIdForProject(projectId));
            if (existingBeforeCreate != null) {
                log.info("创建前已存在同名知识库，跳过 POST projectId={} datasetId={}", projectId, existingBeforeCreate);
                JSONObject reused = new JSONObject();
                reused.put("id", existingBeforeCreate);
                reused.put("reused", true);
                return reused;
            }
        }

        JSONObject resp = postCa(baseUrl + "/console/api/datasets", ca, datasetBody);
        String datasetId = extractDatasetId(resp);
        if (datasetId != null) return resp;
        String err = extractDifyErrorMessage(resp).toLowerCase(Locale.ROOT);
        if (!(err.contains("dataset_name_duplicate") || err.contains("already exists"))) {
            return resp;
        }
        if (datasetName == null) return resp;
        String existingDatasetId = projectId != null && projectId > 0
                ? findBestDatasetIdForProject(baseUrl, ca, projectId, null)
                : null;
        if (existingDatasetId == null) {
            log.warn("Dify Dataset 重名但未找到可复用的数据集 name={}", datasetName);
            return resp;
        }
        log.info("Dify Dataset 重名：复用已有数据集 datasetId={} name={}", existingDatasetId, datasetName);
        JSONObject reused = new JSONObject();
        reused.put("id", existingDatasetId);
        reused.put("reused", true);
        return reused;
    }

    private String findBestDatasetIdForProject(String baseUrl, ConsoleAuth ca, Long projectId, String preferredStoredId) {
        if (projectId == null || projectId <= 0) return null;
        return findBestDatasetIdByName(baseUrl, ca, projectId, preferredStoredId);
    }

    private String findBestDatasetIdByName(String baseUrl, ConsoleAuth ca, Long projectId, String preferredStoredId) {
        List<JSONObject> matches = listDatasetsForProject(baseUrl, ca, projectId);
        if (matches.isEmpty()) return null;
        if (matches.size() > 1) {
            List<String> ids = new ArrayList<String>(matches.size());
            for (JSONObject item : matches) {
                String id = item == null ? null : trimToNull(item.getString("id"));
                if (id != null) ids.add(id);
            }
            String datasetName = buildDatasetNameFromMdFile(projectId);
            log.warn("Dify 存在 {} 个本项目知识库 projectId={} name={} ids={}，将择优绑定其一",
                    matches.size(), projectId, datasetName, ids);
        }
        String preferred = trimToNull(preferredStoredId);
        if (preferred != null) {
            for (JSONObject item : matches) {
                String id = item == null ? null : trimToNull(item.getString("id"));
                if (preferred.equals(id) && isDatasetAccessible(baseUrl, ca, id)) {
                    return id;
                }
            }
        }
        String canonicalName = buildDatasetNameFromMdFile(projectId);
        JSONObject best = null;
        long bestKey = Long.MIN_VALUE;
        for (JSONObject candidate : matches) {
            if (candidate == null) continue;
            String name = trimToNull(candidate.getString("name"));
            long key = datasetSortKey(candidate);
            if (canonicalName.equals(name)) {
                key += 1_000_000_000_000L;
            }
            if (best == null || key > bestKey) {
                best = candidate;
                bestKey = key;
            }
        }
        return best == null ? null : trimToNull(best.getString("id"));
    }

    private int countDatasetsByExactName(String baseUrl, ConsoleAuth ca, String datasetName) {
        if (datasetName == null || !datasetName.startsWith("kb-") || !datasetName.endsWith(".md")) {
            return listDatasetsByExactName(baseUrl, ca, datasetName).size();
        }
        String idPart = datasetName.substring(3, datasetName.length() - 3);
        try {
            Long projectId = Long.parseLong(idPart);
            return listDatasetsForProject(baseUrl, ca, projectId).size();
        } catch (NumberFormatException e) {
            return listDatasetsByExactName(baseUrl, ca, datasetName).size();
        }
    }

    /**
     * 匹配本项目知识库：精确名 kb-{id}.md，以及 Dify /datasets/init 产生的 kb-{id}.md... 别名。
     */
    private boolean isProjectDatasetName(Long projectId, String name) {
        if (projectId == null || name == null) return false;
        String canonical = buildDatasetNameFromMdFile(projectId);
        String trimmed = name.trim();
        if (canonical.equals(trimmed)) return true;
        if ((canonical + "...").equals(trimmed)) return true;
        return trimmed.startsWith(canonical) && trimmed.endsWith("...");
    }

    private List<JSONObject> listDatasetsForProject(String baseUrl, ConsoleAuth ca, Long projectId) {
        List<JSONObject> matches = new ArrayList<JSONObject>();
        if (projectId == null || projectId <= 0 || ca == null) return matches;
        for (int page = 1; page <= DATASET_LIST_MAX_PAGES; page++) {
            JSONObject listResp = getCa(baseUrl + "/console/api/datasets?page=" + page
                    + "&limit=" + DATASET_LIST_PAGE_LIMIT, ca);
            if (listResp == null) break;
            JSONArray arr = extractDatasetListArray(listResp);
            if (arr == null || arr.isEmpty()) break;
            for (int i = 0; i < arr.size(); i++) {
                JSONObject item = arr.getJSONObject(i);
                if (item == null) continue;
                String name = trimToNull(item.getString("name"));
                if (isProjectDatasetName(projectId, name)) {
                    matches.add(item);
                }
            }
            if (!shouldFetchNextDatasetPage(listResp, arr.size())) break;
        }
        return matches;
    }

    private List<JSONObject> listDatasetsByExactName(String baseUrl, ConsoleAuth ca, String datasetName) {
        List<JSONObject> matches = new ArrayList<JSONObject>();
        if (datasetName == null || datasetName.trim().isEmpty() || ca == null) {
            return matches;
        }
        String normalizedName = datasetName.trim();
        for (int page = 1; page <= DATASET_LIST_MAX_PAGES; page++) {
            JSONObject listResp = getCa(baseUrl + "/console/api/datasets?page=" + page
                    + "&limit=" + DATASET_LIST_PAGE_LIMIT, ca);
            if (listResp == null) break;
            JSONArray arr = extractDatasetListArray(listResp);
            if (arr == null || arr.isEmpty()) break;
            for (int i = 0; i < arr.size(); i++) {
                JSONObject item = arr.getJSONObject(i);
                if (item == null) continue;
                String name = trimToNull(item.getString("name"));
                if (normalizedName.equals(name)) {
                    matches.add(item);
                }
            }
            if (!shouldFetchNextDatasetPage(listResp, arr.size())) break;
        }
        return matches;
    }

    private JSONArray extractDatasetListArray(JSONObject listResp) {
        if (listResp == null) return null;
        JSONArray arr = listResp.getJSONArray("data");
        if (arr != null) return arr;
        return listResp.getJSONArray("datasets");
    }

    private boolean shouldFetchNextDatasetPage(JSONObject listResp, int pageSize) {
        if (listResp == null) return false;
        Boolean hasMore = listResp.getBoolean("has_more");
        if (hasMore != null) return hasMore;
        return pageSize >= DATASET_LIST_PAGE_LIMIT;
    }

    private long datasetSortKey(JSONObject item) {
        if (item == null) return 0L;
        Long updated = item.getLong("updated_at");
        if (updated != null && updated > 0L) return updated;
        Long created = item.getLong("created_at");
        return created == null ? 0L : created;
    }

    private String trimToNull(String value) {
        if (value == null) return null;
        String v = value.trim();
        return v.isEmpty() ? null : v;
    }

    private String buildDatasetNameFromMdFile(Long projectId) {
        return "kb-" + projectId + ".md";
    }

    private static class ConsoleAuth {
        String authorization;
        String cookie;
        String csrfToken;
    }

    /** console token 内存缓存，避免每次 Dataset 操作都重新登录 */
    private static class CachedConsoleAuth {
        final ConsoleAuth auth;
        final long createdAt;
        CachedConsoleAuth(ConsoleAuth auth) { this.auth = auth; this.createdAt = System.currentTimeMillis(); }
        boolean isExpired() { return System.currentTimeMillis() - createdAt > 25 * 60 * 1000L; }
    }

    private static class UploadDocumentResult {
        final String docId;
        final String errorCode;
        final String errorMessage;

        private UploadDocumentResult(String docId, String errorCode, String errorMessage) {
            this.docId = docId;
            this.errorCode = errorCode == null ? "" : errorCode;
            this.errorMessage = errorMessage;
        }

        static UploadDocumentResult success(String docId) {
            return new UploadDocumentResult(docId, "", null);
        }

        static UploadDocumentResult failed(String errorCode, String errorMessage) {
            return new UploadDocumentResult(null, errorCode, errorMessage == null ? "" : errorMessage);
        }
    }

    private static class DatasetResolution {
        final boolean success;
        final boolean reused;
        final String datasetId;
        final String source;
        final String errorMessage;

        private DatasetResolution(boolean success, boolean reused, String datasetId, String source, String errorMessage) {
            this.success = success;
            this.reused = reused;
            this.datasetId = datasetId;
            this.source = source == null ? "" : source;
            this.errorMessage = errorMessage == null ? "" : errorMessage;
        }

        static DatasetResolution reused(String datasetId, String source) {
            return new DatasetResolution(true, true, datasetId, source, "");
        }

        static DatasetResolution created(String datasetId) {
            return new DatasetResolution(true, false, datasetId, "created", "");
        }

        static DatasetResolution failed(String errorMessage) {
            return new DatasetResolution(false, false, null, "", errorMessage);
        }

        String sourceLabel() {
            if ("db".equals(source)) return "项目已绑定";
            if ("dify_name".equals(source)) return "Dify 同名库";
            return source;
        }
    }

    private final java.util.concurrent.ConcurrentHashMap<String, CachedConsoleAuth> consoleAuthCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    /** 保证同一 email 同一时刻只发起一次登录请求 */
    private final Object consoleAuthLock = new Object();

    /**
     * 登录 Dify console，返回可直接用于 /console/api/datasets 的 ConsoleAuth。
     * 结果缓存 25 分钟；双重检查锁保证并发下只登录一次。
     */
    private ConsoleAuth getConsoleAuth(Long projectId) {
        String email = getEnvValue("Dify_Email", getEnvValue("DIFY_EMAIL", "")).trim();
        String username = getEnvValue("Dify_UserName", getEnvValue("DIFY_USERNAME", "")).trim();
        String password = getEnvValue("Dify_Password", getEnvValue("DIFY_PASSWORD", "")).trim();
        if (email.isEmpty() && username.contains("@")) email = username;
        if (email.isEmpty() || password.isEmpty()) {
            log.warn("Dify 控制台账号未配置（Dify_Email / Dify_Password），无法执行知识库操作");
            return null;
        }
        String cacheKey = email;
        // 快速路径：有效缓存直接返回
        CachedConsoleAuth cached = consoleAuthCache.get(cacheKey);
        if (cached != null && !cached.isExpired()) {
            return cached.auth;
        }
        // 慢路径：加锁，二次检查，只让一个线程实际登录
        synchronized (consoleAuthLock) {
            cached = consoleAuthCache.get(cacheKey);
            if (cached != null && !cached.isExpired()) {
                return cached.auth;
            }
            ConsoleAuth auth = loginConsoleAuth(getDifyBaseUrl(), email, password);
            if (auth == null) {
                log.error("Dify 控制台登录失败，email={}", email);
                return null;
            }
            consoleAuthCache.put(cacheKey, new CachedConsoleAuth(auth));
            log.info("Dify 控制台登录成功，console token 已缓存 email={}", email);
            return auth;
        }
    }

    // ── Dataset 专用 HTTP 工具（使用 console token，路径 /console/api/datasets）──

    private HttpURLConnection openConnCa(String urlStr, ConsoleAuth auth, String method) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod(method);
        conn.setRequestProperty("Content-Type", "application/json");
        if (auth.authorization != null && !auth.authorization.isEmpty()) {
            conn.setRequestProperty("Authorization", auth.authorization);
        }
        if (auth.cookie != null && !auth.cookie.isEmpty()) {
            conn.setRequestProperty("Cookie", auth.cookie);
        }
        if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
            conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
        }
        conn.setConnectTimeout(getDifyConnectTimeoutMs());
        conn.setReadTimeout(getDifyReadTimeoutMs());
        if ("POST".equals(method) || "PATCH".equals(method)) conn.setDoOutput(true);
        return conn;
    }

    private JSONObject postCa(String url, ConsoleAuth auth, Map<String, Object> body) {
        return writeCa("POST", url, auth, body);
    }

    private JSONObject patchCa(String url, ConsoleAuth auth, Map<String, Object> body) {
        return writeCa("PATCH", url, auth, body);
    }

    private JSONObject writeCa(String method, String url, ConsoleAuth auth, Map<String, Object> body) {
        try {
            HttpURLConnection conn = openConnCa(url, auth, method);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(JSON.toJSONString(body).getBytes(StandardCharsets.UTF_8));
            }
            return readResponse(conn);
        } catch (Exception e) {
            log.error("Dify console {} 失败 url={}: {}", method, url, e.getMessage());
            return null;
        }
    }

    private JSONObject postMultipartFileCa(String url, ConsoleAuth auth,
                                           String fileName, byte[] fileContent, String contentType) {
        String boundary = "----CodeAuditBoundary" + System.currentTimeMillis();
        try {
            URL endpoint = new URL(url);
            HttpURLConnection conn = (HttpURLConnection) endpoint.openConnection();
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setConnectTimeout(getDifyConnectTimeoutMs());
            conn.setReadTimeout(getDifyReadTimeoutMs());
            conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
            if (auth.authorization != null && !auth.authorization.isEmpty()) {
                conn.setRequestProperty("Authorization", auth.authorization);
            }
            if (auth.cookie != null && !auth.cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", auth.cookie);
            }
            if (auth.csrfToken != null && !auth.csrfToken.isEmpty()) {
                conn.setRequestProperty("X-CSRF-Token", auth.csrfToken);
            }
            try (OutputStream os = conn.getOutputStream()) {
                writeMultipartField(os, boundary, "source", "datasets");
                writeMultipartFile(os, boundary, "file", fileName, fileContent, contentType);
                os.write(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
            return readResponse(conn);
        } catch (Exception e) {
            log.error("Dify console multipart POST 失败 url={}: {}", url, e.getMessage());
            return null;
        }
    }

    private void writeMultipartFile(OutputStream os, String boundary, String fieldName,
                                    String fileName, byte[] fileContent, String contentType) throws IOException {
        String safeContentType = (contentType == null || contentType.trim().isEmpty())
                ? "application/octet-stream"
                : contentType;
        os.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
        os.write(("Content-Disposition: form-data; name=\"" + fieldName + "\"; filename=\"" + fileName + "\"\r\n")
                .getBytes(StandardCharsets.UTF_8));
        os.write(("Content-Type: " + safeContentType + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        if (fileContent != null && fileContent.length > 0) {
            os.write(fileContent);
        }
        os.write("\r\n".getBytes(StandardCharsets.UTF_8));
    }

    private void writeMultipartField(OutputStream os, String boundary, String fieldName, String fieldValue) throws IOException {
        os.write(("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8));
        os.write(("Content-Disposition: form-data; name=\"" + fieldName + "\"\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        os.write((fieldValue == null ? "" : fieldValue).getBytes(StandardCharsets.UTF_8));
        os.write("\r\n".getBytes(StandardCharsets.UTF_8));
    }

    private JSONObject getCa(String url, ConsoleAuth auth) {
        try {
            HttpURLConnection conn = openConnCa(url, auth, "GET");
            return readResponse(conn);
        } catch (Exception e) {
            log.error("Dify console GET 失败 url={}: {}", url, e.getMessage());
            return null;
        }
    }

    private boolean deleteCa(String url, ConsoleAuth auth) {
        try {
            HttpURLConnection conn = openConnCa(url, auth, "DELETE");
            int code = conn.getResponseCode();
            return code == 200 || code == 204;
        } catch (Exception e) {
            log.error("Dify console DELETE 失败 url={}: {}", url, e.getMessage());
            return false;
        }
    }

    private void saveEnvVariable(String varName, String value, String description) {
        try {
            EnvVariable ev = envVariableRepository.findByVarName(varName).orElse(new EnvVariable());
            ev.setVarName(varName);
            ev.setVarValue(value);
            ev.setVarType("STRING");
            ev.setEnabled(true);
            if (description != null && (ev.getVarDescription() == null || ev.getVarDescription().isEmpty())) {
                ev.setVarDescription(description);
            }
            envVariableRepository.save(ev);
        } catch (Exception e) {
            log.warn("保存环境变量 {} 失败: {}", varName, e.getMessage());
        }
    }

    private void deleteEnvVariable(String varName) {
        try {
            envVariableRepository.findByVarName(varName).ifPresent(envVariableRepository::delete);
        } catch (Exception e) {
            log.warn("删除环境变量 {} 失败: {}", varName, e.getMessage());
        }
    }

    private KbValidationResult validateKbContent(String md) {
        List<String> issues = new ArrayList<>();
        if (md == null || md.trim().isEmpty()) {
            issues.add("文档为空");
            return new KbValidationResult(false, issues);
        }
        for (String section : KnowledgeBaseMdBuilder.REQUIRED_SECTIONS) {
            if (!md.contains("## " + section)) {
                issues.add("缺失章节：" + section);
            }
        }
        if (!md.contains("[src:") && !md.contains("[cfg:") && !md.contains("[doc:")) {
            issues.add("关键结论缺少证据引用");
        }
        String lower = md.toLowerCase(Locale.ROOT);
        if (lower.contains("攻击步骤") || lower.contains("漏洞利用") || lower.contains("exploit poc")) {
            issues.add("包含禁止内容（攻击步骤/漏洞利用）");
        }
        return new KbValidationResult(issues.isEmpty(), issues);
    }

    private static class KbValidationResult {
        final boolean passed;
        final List<String> issues;
        KbValidationResult(boolean passed, List<String> issues) {
            this.passed = passed;
            this.issues = issues;
        }
    }

    private interface ProgressListener {
        void send(String eventName, Map<String, Object> payload);

        default boolean isCancelled() { return false; }

        default void status(String status, String message) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("status", status);
            payload.put("message", message);
            send("status", payload);
        }

        default void progress(int percentage, int sectionIndex, int round, String message) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("percentage", Math.max(0, Math.min(100, percentage)));
            payload.put("sectionIndex", sectionIndex);
            payload.put("round", round);
            payload.put("message", message);
            send("progress", payload);
        }
    }

    private static class BuildHistoryContext {
        Long projectId;
        String projectName;
        String actionType;
        long startedAtMs;
        RagBuildHistory row;
        List<Map<String, Object>> progressLogs = new ArrayList<Map<String, Object>>();
    }

    private static class HistoryProgressListener implements ProgressListener {
        private final ProgressListener delegate;
        private final BuildHistoryContext history;

        private HistoryProgressListener(ProgressListener delegate, BuildHistoryContext history) {
            this.delegate = delegate;
            this.history = history;
        }

        @Override
        public void send(String eventName, Map<String, Object> payload) {
            if (history != null) {
                Map<String, Object> entry = new LinkedHashMap<String, Object>();
                entry.put("ts", System.currentTimeMillis());
                entry.put("event", eventName);
                entry.put("payload", payload == null ? Collections.emptyMap() : new LinkedHashMap<String, Object>(payload));
                history.progressLogs.add(entry);
            }
            delegate.send(eventName, payload);
        }

        @Override
        public boolean isCancelled() {
            return delegate.isCancelled();
        }
    }

    private static class NoopProgressListener implements ProgressListener {
        private static final NoopProgressListener INSTANCE = new NoopProgressListener();

        @Override
        public void send(String eventName, Map<String, Object> payload) {
            // no-op
        }
    }

    private static class SseProgressListener implements ProgressListener {
        private final SseEmitter emitter;
        private volatile boolean cancelled = false;
        private volatile String phase = "unknown";
        private static final int MAX_PROMPT_CHARS = 8000;
        private static final int MAX_GENERIC_TEXT_CHARS = 12000;
        private static final int MAX_TOKEN_CHUNK_CHARS = 3500;

        private SseProgressListener(SseEmitter emitter) {
            this.emitter = emitter;
            // 任何终止场景（complete/timeout/error）均标记取消，避免后续写入
            emitter.onCompletion(this::markCancelled);
            emitter.onTimeout(() -> {
                markCancelled();
                // 确保 emitter 被正常关闭（Spring 要求 onTimeout 内调用 complete）
                try { emitter.complete(); } catch (Exception ignored) {}
            });
            emitter.onError(t -> markCancelled());
        }

        void markCancelled() {
            this.cancelled = true;
        }

        @Override
        public boolean isCancelled() {
            return cancelled;
        }

        @Override
        public void send(String eventName, Map<String, Object> payload) {
            if (cancelled) return;
            try {
                Map<String, Object> normalizedPayload = payload == null
                        ? new LinkedHashMap<String, Object>()
                        : new LinkedHashMap<>(payload);
                capLongFields(eventName, normalizedPayload);
                if ("status".equals(eventName)) {
                    Object status = normalizedPayload.get("status");
                    if (status instanceof String && !((String) status).trim().isEmpty()) {
                        phase = (String) status;
                    }
                }

                if ("section_token".equals(eventName)) {
                    Object chunkObj = normalizedPayload.get("chunk");
                    String chunk = chunkObj instanceof String ? (String) chunkObj : "";
                    if (chunk.length() > MAX_TOKEN_CHUNK_CHARS) {
                        int total = (chunk.length() + MAX_TOKEN_CHUNK_CHARS - 1) / MAX_TOKEN_CHUNK_CHARS;
                        for (int i = 0; i < total; i++) {
                            int start = i * MAX_TOKEN_CHUNK_CHARS;
                            int end = Math.min(chunk.length(), start + MAX_TOKEN_CHUNK_CHARS);
                            Map<String, Object> partPayload = new LinkedHashMap<>(normalizedPayload);
                            partPayload.put("chunk", chunk.substring(start, end));
                            partPayload.put("chunkPartIndex", i + 1);
                            partPayload.put("chunkPartTotal", total);
                            partPayload.put("chunked", true);
                            emit(eventName, partPayload);
                        }
                        return;
                    }
                }
                emit(eventName, normalizedPayload);
            } catch (Exception e) {
                if (!cancelled) {
                    log.warn("发送知识库 SSE 事件失败 event={}: {}", eventName, e.getMessage());
                    cancelled = true;
                }
            }
        }

        private void emit(String eventName, Map<String, Object> payload) throws IOException {
            // 标准事件外壳：前端可稳定消费 eventType/payload，旧字段仍平铺保留兼容
            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("eventVersion", "v1");
            envelope.put("eventId", UUID.randomUUID().toString());
            envelope.put("eventType", eventName);
            envelope.put("phase", phase);
            envelope.put("uiCategory", mapUiCategory(eventName));
            envelope.put("timestamp", System.currentTimeMillis());
            envelope.put("payload", payload);
            envelope.putAll(payload);
            emitter.send(SseEmitter.event().name(eventName).data(envelope));
        }

        private void capLongFields(String eventName, Map<String, Object> payload) {
            if (payload == null || payload.isEmpty()) return;
            if ("section_prompt".equals(eventName)) {
                Object promptObj = payload.get("prompt");
                if (promptObj instanceof String) {
                    String prompt = (String) promptObj;
                    if (prompt.length() > MAX_PROMPT_CHARS) {
                        payload.put("promptOriginalLength", prompt.length());
                        payload.put("promptTruncated", true);
                        payload.put("prompt", prompt.substring(0, MAX_PROMPT_CHARS) + "\n\n...[提示词过长，已截断展示]...");
                    }
                }
            }
            for (Map.Entry<String, Object> entry : payload.entrySet()) {
                Object value = entry.getValue();
                if (!(value instanceof String)) continue;
                String text = (String) value;
                if (text.length() <= MAX_GENERIC_TEXT_CHARS) continue;
                if ("chunk".equals(entry.getKey()) && "section_token".equals(eventName)) continue;
                entry.setValue(text.substring(0, MAX_GENERIC_TEXT_CHARS) + "\n\n...[内容过长，已截断]...");
            }
        }

        private String mapUiCategory(String eventName) {
            if (eventName == null) return "system";
            if ("section_prompt".equals(eventName) || "file_request".equals(eventName)) return "prompt";
            if ("section_token".equals(eventName) || "file_supplied".equals(eventName)) return "response";
            if ("status".equals(eventName) || "progress".equals(eventName) || "section_done".equals(eventName) || "md_generating".equals(eventName)) return "progress";
            if ("error".equals(eventName)) return "error";
            if ("done".equals(eventName)) return "system";
            return "system";
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    // 语义轮次增强引擎（5轮定向分析 + CFR反编译 + 综合生成）
    // ══════════════════════════════════════════════════════════════════════════

    private IterativeResult runSemanticRoundEnhancement(
            Long projectId, String projectName, String version, Path archivePath,
            String seedMd,
            List<KnowledgeBaseMdBuilder.Snippet> sourceSnippets,
            List<KnowledgeBaseMdBuilder.Snippet> docSnippets,
            List<KnowledgeBaseMdBuilder.Snippet> configSnippets,
            ProgressListener progress, boolean streamMode,
            RagCheckpoint resumeCheckpoint) {

        IterativeResult result = new IterativeResult();
        BuildSessionContext ctx = new BuildSessionContext();
        ctx.setProjectId(projectId);
        ctx.setProjectName(projectName);
        ctx.setProjectVersion(version);
        ctx.setArchivePath(archivePath);
        ctx.setMaxRounds(5);
        initBuildSessionConversation(ctx);

        // 1. 合并所有片段，并对 JAR 内 .class 文件做 CFR 反编译补充
        List<KnowledgeBaseMdBuilder.Snippet> allSnippets = new ArrayList<>();
        allSnippets.addAll(sourceSnippets);
        allSnippets.addAll(docSnippets);
        allSnippets.addAll(configSnippets);

        if (archivePath != null && archivePath.toFile().exists()) {
            List<KnowledgeBaseMdBuilder.Snippet> decompiled = collectDecompiledClassSnippets(archivePath);
            if (!decompiled.isEmpty()) {
                log.info("CFR 反编译得到 {} 个类文件片段", decompiled.size());
                allSnippets.addAll(decompiled);
            }
        }

        // 2. 按语义角色分组
        Map<SemanticFileClassifier.Role, List<KnowledgeBaseMdBuilder.Snippet>> roleGroups =
                SemanticFileClassifier.classify(allSnippets);

        // 2b. 根据项目规模确定处理策略
        ProjectScale scale = detectProjectScale(allSnippets);
        log.info("项目规模检测：总 snippet={}, scale={}", allSnippets.size(), scale);
        // 大项目适当扩大反编译类数量（已在收集阶段完成，此处日志记录即可）

        // 3. 五轮定向分析（支持从检查点恢复）
        RagCheckpoint currentCp = resumeCheckpoint != null ? resumeCheckpoint : new RagCheckpoint();
        currentCp.projectScale = scale.name();
        StringBuilder cumulative = new StringBuilder(
                resumeCheckpoint != null ? resumeCheckpoint.cumulativeSummary : "");
        int completedRounds = resumeCheckpoint != null ? resumeCheckpoint.completedRounds.size() : 0;

        for (int i = 0; i < ROUND_ROLES.length; i++) {
            if (progress.isCancelled()) break;

            // 跳过已完成的轮次（检查点恢复）
            if (resumeCheckpoint != null && resumeCheckpoint.completedRounds.contains(i)) {
                log.info("跳过已完成轮次 {} (检查点恢复)", i + 1);
                progress.send("section_done", buildSkippedRoundEvent(i + 1, ROUND_LABELS[i]));
                continue;
            }

            ctx.setRound(i + 1);
            String label = ROUND_LABELS[i];
            SemanticFileClassifier.Role role = ROUND_ROLES[i];

            List<KnowledgeBaseMdBuilder.Snippet> files = new ArrayList<>(
                    roleGroups.getOrDefault(role, Collections.emptyList()));
            if (scale == ProjectScale.SMALL && files.size() > MAX_FILES_PER_ROUND_SEMANTIC) {
                files = files.subList(0, MAX_FILES_PER_ROUND_SEMANTIC);
            }

            progress.progress(20 + i * 12, i + 1, 0, "语义轮次 " + (i + 1) + "：" + label);
            Map<String, Object> roundStart = new LinkedHashMap<>();
            roundStart.put("round", i + 1);
            roundStart.put("label", label);
            roundStart.put("fileCount", files.size());
            progress.send("section_done", roundStart);

            String summary;
            try {
                summary = executeSemanticRound(i, ctx, files, cumulative.toString(), label, progress, scale);
            } catch (RecoverableRagException e) {
                // 保存检查点后向前端推送可恢复错误，再向上抛出终止流程
                currentCp.failedAtRound = i;
                currentCp.errorCode = e.errorType.name();
                currentCp.cumulativeSummary = cumulative.toString();
                saveCheckpoint(projectId, currentCp);
                Map<String, Object> errData = new LinkedHashMap<>();
                errData.put("phase", "error");
                errData.put("errorCode", e.errorType.name());
                errData.put("message", buildRecoverableMsg(e.errorType, i + 1));
                errData.put("recoverable", true);
                errData.put("checkpointRound", i);
                progress.send("error", errData);
                throw e;
            }

            Map<String, Object> tokenEvent = new LinkedHashMap<>();
            tokenEvent.put("section", "round-" + (i + 1));
            tokenEvent.put("round", i + 1);
            tokenEvent.put("chunk", summary);
            progress.send("section_token", tokenEvent);

            if (summary != null && !summary.trim().isEmpty()) {
                cumulative.append("\n\n### ").append(label).append("\n").append(summary);
            }
            // 成功后更新并持久化检查点，同时重置失败标记，避免旧错误码被遗留
            currentCp.completedRounds.add(i);
            currentCp.cumulativeSummary = cumulative.toString();
            currentCp.failedAtRound = -1;
            currentCp.errorCode = "";
            saveCheckpoint(projectId, currentCp);
            // 持久化本轮对话（轮次标签作为 user 消息，AI 摘要作为 assistant 消息）
            saveRagRoundMessage(projectId, "user", "[RAG 第" + (i + 1) + "轮] " + label);
            if (summary != null && !summary.trim().isEmpty()) {
                saveRagRoundMessage(projectId, "assistant", summary);
            }
            completedRounds++;
        }

        // 4. 综合生成最终知识库 MD
        progress.status("writing", "综合写入：整合五轮分析生成知识库文档");
        ctx.setRound(6);
        Map<String, Object> mdGenEvent = new LinkedHashMap<>();
        mdGenEvent.put("progress", 88);
        progress.send("md_generating", mdGenEvent);

        String finalMd = generateFinalMarkdownFromSummaries(ctx, cumulative.toString(), allSnippets, streamMode, progress);
        if (finalMd == null || finalMd.trim().isEmpty()) {
            finalMd = seedMd;
        }
        finalMd = sanitizeForKnowledgeBase(finalMd);

        // 5. 门禁校验
        KbValidationResult vr = validateKbContent(finalMd);
        String qualityStatus = "COMPLETE";
        List<String> validationIssues = new ArrayList<>();
        if (!vr.passed) {
            log.warn("综合MD校验失败，触发重生成: {}", vr.issues);
            Map<String, Object> retryEvent = new LinkedHashMap<>();
            retryEvent.put("progress", 95);
            retryEvent.put("retry", true);
            progress.send("md_generating", retryEvent);
            String retryMd = generateFinalMarkdownFromSummaries(ctx, cumulative.toString(), allSnippets, streamMode, progress);
            if (retryMd != null && !retryMd.trim().isEmpty()) {
                retryMd = sanitizeForKnowledgeBase(retryMd);
                KbValidationResult retryVr = validateKbContent(retryMd);
                finalMd = retryMd;
                if (!retryVr.passed) {
                    qualityStatus = "PARTIAL";
                    validationIssues = retryVr.issues;
                }
            } else {
                qualityStatus = "PARTIAL";
                validationIssues = vr.issues;
            }
        }

        // 构建成功 → 清除检查点
        clearCheckpoint(projectId);

        // 6. 统计覆盖率
        int coveredSections = 0;
        for (String section : KnowledgeBaseMdBuilder.REQUIRED_SECTIONS) {
            if (isSectionCovered(extractSection(finalMd, section))) coveredSections++;
        }

        result.mdContent = finalMd;
        result.totalSections = KnowledgeBaseMdBuilder.REQUIRED_SECTIONS.size();
        result.iterationRounds = completedRounds;
        result.convergedSections = coveredSections;
        result.sectionCoverage = result.totalSections == 0 ? 0.0d
                : (double) coveredSections / (double) result.totalSections;
        result.qualityStatus = qualityStatus;
        result.validationIssues = validationIssues;
        JSONObject state = new JSONObject();
        state.put("mode", "semantic_round");
        state.put("sectionCoverage", result.sectionCoverage);
        state.put("totalSections", result.totalSections);
        state.put("convergedSections", result.convergedSections);
        state.put("iterationRounds", result.iterationRounds);
        state.put("decompiled", allSnippets.stream()
                .filter(s -> s.getPath() != null && s.getPath().startsWith("src:BOOT-INF/")).count());
        result.sectionStatesJson = state.toJSONString();
        return result;
    }

    /**
     * 执行单轮语义分析，根据项目规模自动选择策略：
     * - SMALL：单次全内容提问（原有逻辑）
     * - MEDIUM/LARGE：分批次处理，每批滚动累积摘要
     * 每次尝试若回复不足则重试，两次失败则兜底。
     */
    private String executeSemanticRound(int roundIndex, BuildSessionContext ctx,
                                         List<KnowledgeBaseMdBuilder.Snippet> files,
                                         String priorUnderstanding, String label,
                                         ProgressListener progress, ProjectScale scale) {
        if (files.isEmpty()) {
            log.info("语义轮次 {} ({}) 无匹配文件", roundIndex + 1, label);
            return "";
        }

        if (scale == ProjectScale.SMALL) {
            return executeSingleRound(roundIndex, ctx, files, priorUnderstanding, label, progress, MAX_FILE_CHARS);
        } else {
            int batchSize   = scale == ProjectScale.LARGE ? BATCH_SIZE_LARGE  : BATCH_SIZE_MEDIUM;
            int contentLimit= scale == ProjectScale.LARGE ? CONTENT_LIMIT_LARGE : CONTENT_LIMIT_MEDIUM;
            return executeBatchedRound(roundIndex, ctx, files, priorUnderstanding, label, progress, batchSize, contentLimit, scale);
        }
    }

    /** 单批次执行（小项目或单批回退）：尝试→重试→兜底（可恢复错误则抛出） */
    private String executeSingleRound(int roundIndex, BuildSessionContext ctx,
                                       List<KnowledgeBaseMdBuilder.Snippet> files,
                                       String priorUnderstanding, String label,
                                       ProgressListener progress, int contentLimit) {
        RagErrorType lastErrorType = RagErrorType.SUCCESS;

        String prompt = buildSemanticRoundPromptWithLimit(roundIndex, ctx, files, priorUnderstanding, contentLimit);
        if (prompt != null && !prompt.isEmpty()) {
            sendPromptEvent(progress, roundIndex, label, prompt, "");
            DifyBlockingResult result = askDifyWithSessionStreaming(
                    prompt, ctx.getConversationId(), "round-" + (roundIndex + 1), roundIndex + 1, progress);
            lastErrorType = result.errorType;
            if (result.errorType.isRecoverable()) {
                log.warn("第{}轮({})遇到可恢复错误: {}", roundIndex + 1, label, result.errorType);
                throw new RecoverableRagException(result.errorType, roundIndex);
            }
            // 仅在非可恢复错误时更新 sessionId，避免重试时携带污染的会话状态
            syncBuildConversationId(ctx, result.conversationId);
            String summary = sanitizeForKnowledgeBase(result.answer);
            if (summary != null && summary.trim().length() >= MIN_ROUND_RESPONSE_CHARS) {
                return summary;
            }
            log.warn("第{}轮({})首次回复不足{}字，启动重试", roundIndex + 1, label, MIN_ROUND_RESPONSE_CHARS);
        }

        // 重试
        String retryPrompt = buildRoundRetryPrompt(roundIndex, label, files);
        sendPromptEvent(progress, roundIndex, label + "(重试)", retryPrompt, "-retry");
        DifyBlockingResult retryResult = askDifyWithSessionStreaming(
                retryPrompt, ctx.getConversationId(), "round-" + (roundIndex + 1) + "-retry", roundIndex + 1, progress);
        lastErrorType = retryResult.errorType;
        if (retryResult.errorType.isRecoverable()) {
            log.warn("第{}轮({})重试遇到可恢复错误: {}", roundIndex + 1, label, retryResult.errorType);
            throw new RecoverableRagException(retryResult.errorType, roundIndex);
        }
        syncBuildConversationId(ctx, retryResult.conversationId);
        String retrySummary = sanitizeForKnowledgeBase(retryResult.answer);
        if (retrySummary != null && retrySummary.trim().length() >= MIN_ROUND_RESPONSE_CHARS / 2) {
            log.info("第{}轮({})重试成功", roundIndex + 1, label);
            return retrySummary;
        }

        log.warn("第{}轮({})两次均未获得有效回复（errorType={}），使用文件内容兜底",
                roundIndex + 1, label, lastErrorType);
        return buildRoundFallbackSummary(roundIndex, label, files);
    }

    /** 分批次执行（中/大型项目）：每批累积摘要，最多 MAX_BATCHES_PER_ROUND 批 */
    private String executeBatchedRound(int roundIndex, BuildSessionContext ctx,
                                        List<KnowledgeBaseMdBuilder.Snippet> files,
                                        String priorUnderstanding, String label,
                                        ProgressListener progress,
                                        int batchSize, int contentLimit, ProjectScale scale) {
        int totalBatches = Math.min(MAX_BATCHES_PER_ROUND, (files.size() + batchSize - 1) / batchSize);
        log.info("第{}轮({}) scale={}, 文件总数={}, 分{}批处理(每批最多{}文件,每文件{}字)",
                roundIndex + 1, label, scale, files.size(), totalBatches, batchSize, contentLimit);

        StringBuilder batchSummary = new StringBuilder();
        for (int b = 0; b < totalBatches; b++) {
            if (progress.isCancelled()) break;
            int from = b * batchSize;
            int to   = Math.min(from + batchSize, files.size());
            List<KnowledgeBaseMdBuilder.Snippet> batch = files.subList(from, to);

            String batchContext = batchSummary.length() == 0
                    ? priorUnderstanding
                    : priorUnderstanding + "\n\n**本轮已分析批次摘要：**\n" + batchSummary.toString();

            String batchPrompt = buildBatchContinuationPrompt(
                    roundIndex, ctx, batch, batchContext, label, b + 1, totalBatches, contentLimit, scale);

            String suffix = "-batch" + (b + 1);
            sendPromptEvent(progress, roundIndex,
                    label + " [批次" + (b + 1) + "/" + totalBatches + "]", batchPrompt, suffix);

            DifyBlockingResult result = askDifyWithSessionStreaming(
                    batchPrompt, ctx.getConversationId(), "round-" + (roundIndex + 1) + suffix, roundIndex + 1, progress);
            if (result.errorType.isRecoverable()) {
                log.warn("第{}轮批次{}遇到可恢复错误: {}", roundIndex + 1, b + 1, result.errorType);
                throw new RecoverableRagException(result.errorType, roundIndex);
            }
            syncBuildConversationId(ctx, result.conversationId);
            String batchResult = sanitizeForKnowledgeBase(result.answer);

            if (batchResult != null && batchResult.trim().length() >= MIN_ROUND_RESPONSE_CHARS / 2) {
                batchSummary.append("\n#### 批次").append(b + 1).append("（文件").append(from + 1)
                        .append("-").append(to).append("）\n").append(batchResult);
                Map<String, Object> ev = new LinkedHashMap<>();
                ev.put("section", "round-" + (roundIndex + 1) + suffix);
                ev.put("round", roundIndex + 1);
                ev.put("batch", b + 1);
                ev.put("chunk", batchResult);
                progress.send("section_token", ev);
            } else {
                log.warn("第{}轮批次{}未返回有效内容，追加兜底", roundIndex + 1, b + 1);
                batchSummary.append("\n#### 批次").append(b + 1).append("\n")
                        .append(buildRoundFallbackSummary(roundIndex, label, batch));
            }
        }

        if (files.size() > totalBatches * batchSize) {
            int skipped = files.size() - totalBatches * batchSize;
            log.info("第{}轮({})批次上限已达，跳过 {} 个文件", roundIndex + 1, label, skipped);
        }

        return batchSummary.length() > 0 ? batchSummary.toString()
                : buildRoundFallbackSummary(roundIndex, label, files);
    }

    private void sendPromptEvent(ProgressListener progress, int roundIndex,
                                  String label, String prompt, String suffix) {
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("section", "round-" + (roundIndex + 1) + suffix);
        ev.put("round", roundIndex + 1);
        ev.put("label", label);
        ev.put("prompt", prompt);
        progress.send("section_prompt", ev);
    }

    /** 重试提示词：简化格式，直接要求列举已观察到的信息 */
    private String buildRoundRetryPrompt(int roundIndex, String label,
                                          List<KnowledgeBaseMdBuilder.Snippet> files) {
        StringBuilder sb = new StringBuilder();
        sb.append("请重新回答。本轮主题是【").append(label).append("】。\n");
        sb.append("直接列出以下内容（Markdown格式，每条附文件路径证据），不要解释或说明：\n\n");
        switch (roundIndex) {
            case 0:
                sb.append("1. 框架名称与版本\n2. 主要依赖列表（名称+版本+用途）\n3. 运行端口与数据库配置\n4. 包结构顶层划分\n");
                break;
            case 1:
                sb.append("1. 所有HTTP接口表（路径 | 方法 | 参数名与类型 | 功能）\n2. 认证要求（哪些公开、哪些需要Token）\n");
                break;
            case 2:
                sb.append("1. 所有实体类及其字段表（类名 | 字段名 | 类型 | 含义）\n2. Service方法列表（方法名 | 参数 | 功能）\n3. 主要业务流程步骤\n");
                break;
            case 3:
                sb.append("1. 认证实现方式（使用了什么机制，具体实现类）\n2. 过滤器/拦截器列表\n3. 角色定义（如有）\n");
                break;
            case 4:
                sb.append("1. 数据库类型和ORM框架\n2. Repository方法表（方法名 | 参数 | 查询说明）\n3. 外部服务/缓存/消息队列（如有）\n");
                break;
            default:
                sb.append("列出本轮文件中的关键类名、方法名和配置项。\n");
        }
        sb.append("\n以下是本轮文件（JSON格式）：\n");
        List<Map<String, String>> filesData = new ArrayList<>();
        for (KnowledgeBaseMdBuilder.Snippet s : files) {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("path", nullSafe(s.getPath()));
            String content = nullSafe(s.getContent());
            item.put("content", content.length() > 1500 ? content.substring(0, 1500) + "...(截断)" : content);
            filesData.add(item);
        }
        sb.append(JSON.toJSONString(filesData));
        return sb.toString();
    }

    /** 兜底摘要：AI 完全失败时，从文件元数据直接提取可读摘要（不含实现细节标注） */
    private String buildRoundFallbackSummary(int roundIndex, String label,
                                              List<KnowledgeBaseMdBuilder.Snippet> files) {
        if (files.isEmpty()) {
            return "证据不足。";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("**").append(label).append("** — 已识别以下文件：\n\n");
        for (KnowledgeBaseMdBuilder.Snippet s : files) {
            String path = nullSafe(s.getPath());
            sb.append("- `").append(path).append("`");
            // 从内容首行提取类声明
            String content = nullSafe(s.getContent());
            int classLine = content.indexOf("public class ");
            if (classLine < 0) classLine = content.indexOf("public interface ");
            if (classLine < 0) classLine = content.indexOf("public enum ");
            if (classLine >= 0) {
                int end = content.indexOf('\n', classLine);
                if (end > classLine) {
                    sb.append("  →  ").append(content.substring(classLine, Math.min(end, classLine + 120)).trim());
                }
            }
            sb.append("\n");
        }
        return sb.toString();
    }

    private ProjectScale detectProjectScale(List<KnowledgeBaseMdBuilder.Snippet> allSnippets) {
        int total = allSnippets == null ? 0 : allSnippets.size();
        if (total >= SCALE_LARGE_THRESHOLD)  return ProjectScale.LARGE;
        if (total >= SCALE_MEDIUM_THRESHOLD) return ProjectScale.MEDIUM;
        return ProjectScale.SMALL;
    }

    /** 构建批次连续提问 prompt（中/大型项目专用） */
    private String buildBatchContinuationPrompt(int roundIndex, BuildSessionContext ctx,
                                                 List<KnowledgeBaseMdBuilder.Snippet> batch,
                                                 String batchContext, String label,
                                                 int batchNo, int totalBatches,
                                                 int contentLimit, ProjectScale scale) {
        StringBuilder sb = new StringBuilder();
        sb.append("你是系统级知识库构建助手。当前是 **【第").append(roundIndex + 1)
                .append("轮：").append(label).append("】批次 ").append(batchNo)
                .append(" / ").append(totalBatches).append("**。\n\n");
        if (scale == ProjectScale.LARGE) {
            sb.append("【大型项目模式】本批文件内容已压缩为方法签名，重点关注类结构和接口声明，无需分析方法体。\n\n");
        }
        if (!batchContext.isEmpty()) {
            sb.append("【前置上下文（系统理解 + 本轮前批次摘要）】\n").append(batchContext).append("\n\n");
        }
        sb.append("【本批文件（").append(batch.size()).append(" 个）】\n");
        List<Map<String, String>> filesData = new ArrayList<>();
        for (KnowledgeBaseMdBuilder.Snippet s : batch) {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("path", nullSafe(s.getPath()));
            String raw = nullSafe(s.getContent());
            String content = scale == ProjectScale.LARGE
                    ? extractSignatures(raw, contentLimit)
                    : (raw.length() > contentLimit ? raw.substring(0, contentLimit) + "\n...(截断)" : raw);
            item.put("content", content);
            filesData.add(item);
        }
        sb.append(JSON.toJSONString(filesData)).append("\n\n");
        sb.append("【输出要求】\n");
        sb.append("- 只输出本批次新增的观察，不要重复前置上下文已有的内容。\n");
        sb.append("- 使用 Markdown 格式，每条附文件路径证据（取文件名部分即可）。\n");
        sb.append("- 禁止安全评估或漏洞描述，只描述实际实现。\n");
        if (batchNo == totalBatches) {
            sb.append("- 这是最后一批，请同时给出本轮（").append(label).append("）的**综合小结**（100字以内）。\n");
        }
        return sb.toString();
    }

    /**
     * 从 Java 源码中提取类声明 + 方法签名，去掉方法体，大幅压缩体积。
     * 用于大型项目模式，保留结构信息抛弃实现细节。
     */
    private String extractSignatures(String content, int maxChars) {
        if (content == null || content.isEmpty()) return "";
        String[] lines = content.split("\n");
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            if (sb.length() >= maxChars) break;
            String t = line.trim();
            // 保留：包声明、注解、类/接口/枚举声明、字段声明、方法签名首行
            boolean keep = t.startsWith("package ")
                    || t.startsWith("@")
                    || t.startsWith("public class ") || t.startsWith("public interface ")
                    || t.startsWith("public enum ") || t.startsWith("public abstract ")
                    || t.startsWith("protected ") || t.startsWith("private ")
                    || t.startsWith("public ") || t.startsWith("static ");
            // 跳过方法体（只有 { 没有结束符的行）和纯闭括号行
            if (keep && !t.equals("{") && !t.equals("}") && !t.equals("};")) {
                sb.append(line).append("\n");
            }
        }
        String result = sb.toString();
        return result.length() > maxChars ? result.substring(0, maxChars) + "\n...(签名截断)" : result;
    }

    private String buildSemanticRoundPrompt(int roundIndex, BuildSessionContext ctx,
                                             List<KnowledgeBaseMdBuilder.Snippet> files,
                                             String priorUnderstanding) {
        return buildSemanticRoundPromptWithLimit(roundIndex, ctx, files, priorUnderstanding, MAX_FILE_CHARS);
    }

    private String buildSemanticRoundPromptWithLimit(int roundIndex, BuildSessionContext ctx,
                                                      List<KnowledgeBaseMdBuilder.Snippet> files,
                                                      String priorUnderstanding, int contentLimit) {
        List<Map<String, String>> filesData = new ArrayList<>();
        for (KnowledgeBaseMdBuilder.Snippet s : files) {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("path", nullSafe(s.getPath()));
            String content = nullSafe(s.getContent());
            item.put("content", content.length() > contentLimit
                    ? content.substring(0, contentLimit) + "\n...(已截断)" : content);
            filesData.add(item);
        }
        Map<String, String> model = new LinkedHashMap<>();
        model.put("projectName", nullSafe(ctx.getProjectName()));
        model.put("projectVersion", nullSafe(ctx.getProjectVersion()));
        model.put("filesJson", JSON.toJSONString(filesData));
        model.put("priorUnderstanding", priorUnderstanding.isEmpty()
                ? "（本轮为首轮，暂无前置理解）" : priorUnderstanding);
        if (roundIndex == 0) {
            model.put("allSourcePaths", buildAllSourcePathsSummary(ctx));
        } else {
            model.put("allSourcePaths", "");
        }
        return promptTemplateService.render(ROUND_TEMPLATES[roundIndex], model);
    }

    private String buildAllSourcePathsSummary(BuildSessionContext ctx) {
        // 通过 zipEntryMap 获取全量路径（若归档存在）
        if (ctx.getArchivePath() == null) return "";
        Map<String, String> zipMap = buildZipEntryMap(ctx.getArchivePath());
        if (zipMap.isEmpty()) return "";
        List<String> srcPaths = new ArrayList<>();
        for (String managed : zipMap.keySet()) {
            if (managed.startsWith("src:")) srcPaths.add(managed);
        }
        Collections.sort(srcPaths);
        if (srcPaths.size() > 80) {
            srcPaths = srcPaths.subList(0, 80);
        }
        return String.join("\n", srcPaths);
    }

    private String generateFinalMarkdownFromSummaries(BuildSessionContext ctx,
                                                       String cumulativeUnderstanding,
                                                       List<KnowledgeBaseMdBuilder.Snippet> allSnippets,
                                                       boolean streamMode,
                                                       ProgressListener progress) {
        // 构建清单摘要（路径列表，供 AI 引用）
        List<String> manifestPaths = new ArrayList<>();
        for (KnowledgeBaseMdBuilder.Snippet s : allSnippets) {
            if (s.getPath() != null) manifestPaths.add(s.getPath());
        }
        String manifestSummary = manifestPaths.size() > 120
                ? JSON.toJSONString(manifestPaths.subList(0, 120)) + "\n...(共 " + manifestPaths.size() + " 个文件)"
                : JSON.toJSONString(manifestPaths);

        Map<String, String> model = new LinkedHashMap<>();
        model.put("projectName", nullSafe(ctx.getProjectName()));
        model.put("projectId", ctx.getProjectId() != null ? String.valueOf(ctx.getProjectId()) : "");
        model.put("projectVersion", nullSafe(ctx.getProjectVersion()));
        model.put("cumulativeUnderstanding", cumulativeUnderstanding.isEmpty()
                ? "（五轮分析均无有效输出）" : cumulativeUnderstanding);
        model.put("manifestSummary", manifestSummary);
        model.put("requiredSections", sectionsAsBulletList());

        String prompt = promptTemplateService.render(ROUND_SYNTHESIS_TEMPLATE, model);
        if (prompt == null || prompt.trim().isEmpty()) return "";

        Map<String, Object> promptEvent = new LinkedHashMap<>();
        promptEvent.put("section", "round-synthesis");
        promptEvent.put("round", ctx.getRound());
        promptEvent.put("prompt", prompt);
        progress.send("section_prompt", promptEvent);

        String md = askDifyForSection(prompt, "round-synthesis", ctx.getRound(), progress, streamMode, ctx.getConversationId());
        if (md == null || md.trim().isEmpty()) {
            md = askDifyForSectionBlocking(prompt, ctx.getConversationId());
        }
        return md == null ? "" : md.trim();
    }

    /**
     * 从 JAR/ZIP 中读取 .class 文件并用 CFR 反编译，
     * 跳过内部类、匿名类和测试类，返回反编译后的源码片段。
     */
    private List<KnowledgeBaseMdBuilder.Snippet> collectDecompiledClassSnippets(Path archivePath) {
        List<KnowledgeBaseMdBuilder.Snippet> result = new ArrayList<>();
        if (archivePath == null || !archivePath.toFile().exists()) return result;
        String lower = archivePath.toString().toLowerCase(Locale.ROOT);
        // 同时支持 .jar 和 .zip（Spring Boot jar 内 BOOT-INF/classes/*.class）
        if (!lower.endsWith(".jar") && !lower.endsWith(".zip")) return result;

        try {
            List<String[]> candidates = new ArrayList<>(); // [entryName, displayPath]
            try (JarFile jarFile = new JarFile(archivePath.toFile())) {
                Enumeration<JarEntry> entries = jarFile.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    String name = entry.getName();
                    if (RagArchivePathFilter.isBlacklisted(name)) continue;
                    if (!name.endsWith(".class")) continue;
                    // 跳过框架/JDK 内部类（保留应用代码）
                    if (isFrameworkClass(name)) continue;
                    // 跳过内部类、匿名类、测试类
                    String simple = name.substring(name.lastIndexOf('/') + 1);
                    if (simple.contains("$")) continue;
                    if (name.contains("/test/") || name.contains("Test.class")
                            || name.endsWith("Tests.class") || name.endsWith("IT.class")) continue;
                    candidates.add(new String[]{name, name});
                }
            }
            // BOOT-INF/classes/ 下的应用类优先；其余同等对待
            candidates.sort((a, b) -> {
                int scoreA = a[0].startsWith("BOOT-INF/classes/") ? 0 : 1;
                int scoreB = b[0].startsWith("BOOT-INF/classes/") ? 0 : 1;
                if (scoreA != scoreB) return Integer.compare(scoreA, scoreB);
                return a[0].compareTo(b[0]);
            });
            if (candidates.size() > MAX_DECOMPILED_CLASSES) {
                candidates = candidates.subList(0, MAX_DECOMPILED_CLASSES);
            }

            try (JarFile jarFile = new JarFile(archivePath.toFile())) {
                for (String[] candidate : candidates) {
                    JarEntry entry = jarFile.getJarEntry(candidate[0]);
                    if (entry == null) continue;
                    try (InputStream is = jarFile.getInputStream(entry)) {
                        byte[] bytes = new byte[(int) entry.getSize()];
                        int read = 0;
                        while (read < bytes.length) {
                            int n = is.read(bytes, read, bytes.length - read);
                            if (n < 0) break;
                            read += n;
                        }
                        String javaSource = FileUploadController.decompileClassFile(bytes, candidate[0]);
                        if (javaSource != null && !javaSource.startsWith("// 反编译失败")
                                && !javaSource.trim().isEmpty()) {
                            String managedPath = "src:" + candidate[1].replace(".class", ".java");
                            result.add(new KnowledgeBaseMdBuilder.Snippet(managedPath, javaSource));
                        }
                    } catch (Exception e) {
                        log.debug("反编译 {} 失败: {}", candidate[0], e.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            log.warn("collectDecompiledClassSnippets 失败: {}", e.getMessage());
        }
        return result;
    }

    private Map<String, Object> buildSkippedRoundEvent(int roundNo, String label) {
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("round", roundNo);
        ev.put("label", label);
        ev.put("skipped", true);
        ev.put("reason", "已从检查点恢复");
        return ev;
    }

    private String buildRecoverableMsg(RagErrorType errorType, int roundNo) {
        String cause = errorType == RagErrorType.QUOTA_EXCEEDED ? "余额不足"
                : errorType == RagErrorType.RATE_LIMITED ? "请求限速"
                : "网络错误";
        return cause + "，已保存到第 " + roundNo + " 轮前的进度，可通过「断点重试」继续。";
    }

    // ── Embedding 模型注入 ────────────────────────────────────────────────────

    /** 将当前配置的 Embedding 模型注入到 Dataset 创建/更新请求体 */
    private void injectEmbeddingModel(Map<String, Object> datasetBody, CreateOverrides overrides) {
        String model = overrides != null ? overrides.getEmbeddingModel() : "";
        String provider = overrides != null ? overrides.getEmbeddingProvider() : "";
        if (model.isEmpty()) model = getEnvValue("DIFY_EMBEDDING_MODEL", "");
        if (provider.isEmpty()) provider = getEnvValue("DIFY_EMBEDDING_PROVIDER", "");
        String normalizedModel = model == null ? "" : model.trim();
        String normalizedProvider = provider == null ? "" : provider.trim();
        if (!normalizedModel.isEmpty()) {
            datasetBody.put("embedding_model", normalizedModel);
        }
        if (!normalizedProvider.isEmpty()) {
            datasetBody.put("embedding_model_provider", normalizedProvider);
        }
        if (!normalizedProvider.isEmpty() && normalizedModel.isEmpty()) {
            log.warn("Embedding provider已配置但model为空，provider={}", normalizedProvider);
        }
        log.info("Dify请求参数 scene=dataset hasEmbeddingModel={} embeddingModel={} embeddingProvider={}",
                !normalizedModel.isEmpty(), normalizedModel, normalizedProvider);
    }

    // ── Dify 独立上传（State 2）────────────────────────────────────────────────

    /**
     * 读取磁盘上已有的 MD 文件，直接上传到 Dify（不执行 LLM 轮次）。
     * create 和 rebuild 两阶段路由共用此方法。
     */
    private Map<String, Object> uploadLocalMdToDifyInternal(Long projectId, String projectName,
                                                              ConsoleAuth ca, String baseUrl,
                                                              ProgressListener progress) {
        Map<String, Object> result = new HashMap<>();
        if (ca == null) {
            result.put("success", false);
            result.put("message", "Dify 控制台账号未配置或登录失败，无法操作知识库");
            return result;
        }
        String mdContent = readMdFromDisk(projectId);
        if (mdContent == null || mdContent.isEmpty()) {
            result.put("success", false);
            result.put("message", "磁盘上未找到已生成的 MD 文件，请先运行知识库生成");
            return result;
        }

        String datasetName = buildDatasetNameFromMdFile(projectId);
        Map<String, Object> datasetBody = new HashMap<>();
        datasetBody.put("name", datasetName);
        datasetBody.put("permission", "only_me");
        datasetBody.put("indexing_technique", "high_quality");
        CreateOverrides persisted = loadPersistedCreateConfig(projectId);
        injectEmbeddingModel(datasetBody, persisted);

        DatasetResolution datasetResolution = resolveProjectDatasetId(projectId, baseUrl, ca, datasetBody, progress);
        if (!datasetResolution.success) {
            result.put("success", false);
            String difyErr = datasetResolution.errorMessage == null ? "" : datasetResolution.errorMessage;
            result.put("message", "Dify Dataset 不可用"
                    + (difyErr.isEmpty() ? "，请检查控制台账号配置" : "：" + difyErr));
            return result;
        }
        String datasetId = datasetResolution.datasetId;
        if (datasetResolution.reused) {
            progress.status("uploading", "复用本项目已有知识库（" + datasetResolution.sourceLabel() + "），替换文档");
        } else {
            progress.status("uploading", "已创建知识库，正在上传文档");
        }
        result.put("datasetReused", datasetResolution.reused);
        result.put("datasetResolveSource", datasetResolution.source);

        String docId = null;
        boolean uploadSucceeded = true;
        String oldDocId = getProjectDocId(projectId);
        if (oldDocId != null) {
            deleteCa(baseUrl + "/console/api/datasets/" + datasetId + "/documents/" + oldDocId, ca);
            clearProjectDocId(projectId);
        }
        UploadDocumentResult uploadResult = uploadTextDocument(baseUrl, ca, datasetId, "kb-" + projectId + ".md", mdContent,
                "high_quality", null, persisted, progress);
        docId = uploadResult.docId;
        if (docId == null && uploadResult.errorMessage != null && !uploadResult.errorMessage.isEmpty()) {
            result.put("success", false);
            result.put("errorCode", uploadResult.errorCode == null || uploadResult.errorCode.isEmpty() ? "UPLOAD_MD_FAILED" : uploadResult.errorCode);
            result.put("phase", "uploading");
            result.put("message", uploadResult.errorMessage);
            return result;
        }
        if (docId == null && (uploadResult.errorMessage == null || uploadResult.errorMessage.isEmpty())) {
            log.info("Dify 文档创建未返回 documentId，但接口未报错，按成功处理 projectId={} datasetId={}", projectId, datasetId);
        }

        if (docId != null) {
            saveProjectDocId(projectId, docId);
            clearMdReady(projectId);
        }
        result.put("success", uploadSucceeded);
        result.put("datasetId", datasetId);
        result.put("documentId", docId);
        result.put("skippedGeneration", true);
        if (uploadSucceeded && datasetId != null && !datasetId.isEmpty()) {
            Map<String, Object> workflowSync = applyWorkflowSyncAfterKbUpdate(
                    projectId, datasetId, progress, result, "知识库已上传，正在将知识库同步到 Dify 工作流");
            mergeWorkflowSyncIntoOverallSuccess(result, workflowSync, docId != null && !docId.isEmpty());
        }
        return result;
    }

    /** 公共 SSE 方法：仅上传 MD 到 Dify，不执行 LLM 轮次 */
    public void uploadMdToDifyStream(Long projectId, String projectName, SseEmitter emitter) {
        SseProgressListener listener = new SseProgressListener(emitter);
        try {
            ConsoleAuth ca = getConsoleAuth(projectId);
            String baseUrl = getDifyBaseUrl();
            if (!isMdReady(projectId) && readMdFromDisk(projectId) == null) {
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "NO_MD_FILE");
                data.put("message", "未找到已生成的 MD 文件，请先运行知识库生成");
                listener.send("error", data);
                return;
            }
            Map<String, Object> result = runWithRagProjectContext(projectId, () ->
                    uploadLocalMdToDifyInternal(projectId, projectName, ca, baseUrl, listener));
            persistStepFailureCheckpoint(projectId, result);
            emitFailureStateIfNeeded(listener, result);
            if (!listener.isCancelled()) listener.send("done", result);
        } catch (Exception e) {
            if (!listener.isCancelled()) {
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "UPLOAD_FAILED");
                data.put("message", e.getMessage() != null ? e.getMessage() : "上传失败");
                listener.send("error", data);
            }
        } finally {
            try { emitter.complete(); } catch (Exception ignored) {}
        }
    }

    // ── 断点恢复公共方法 ──────────────────────────────────────────────────────

    public void resumeKnowledgeBaseStream(Long projectId, String projectName, SseEmitter emitter) {
        SseProgressListener baseListener = new SseProgressListener(emitter);
        BuildHistoryContext history = startBuildHistory(projectId, projectName, "resume");
        ProgressListener listener = new HistoryProgressListener(baseListener, history);
        try {
            RagCheckpoint checkpoint = loadCheckpoint(projectId);
            if (checkpoint == null) {
                finishBuildHistoryFailure(history, "NO_CHECKPOINT", "未找到有效的断点记录", null);
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "NO_CHECKPOINT");
                data.put("message", "未找到有效的断点记录，请重新构建");
                listener.send("error", data);
                return;
            }
            // 以 completedRounds.size() 为准：已完成轮次数即是下一轮的 0-based 索引，+1 转 1-based 显示
            // failedAtRound 可能是历史残留值（多次续建后未更新），不再用于计算续建位置
            int resumeFrom = checkpoint.completedRounds.size() + 1;
            listener.status("resume", "从第 " + resumeFrom + " 轮继续构建");

            String datasetId = getDatasetIdForProject(projectId);
            Map<String, Object> result = runWithRagProjectContext(projectId, () ->
                    resumeKnowledgeBaseInternalImpl(projectId, projectName, checkpoint, listener, datasetId));
            persistStepFailureCheckpoint(projectId, result);
            finishBuildHistorySuccess(history, result);
            if (!listener.isCancelled() && !Boolean.TRUE.equals(result.get("recoverable"))) {
                listener.send("done", result);
            }
        } catch (Exception e) {
            finishBuildHistoryFailure(history, "RESUME_FAILED", e.getMessage(), null);
            if (!listener.isCancelled()) {
                Map<String, Object> data = new LinkedHashMap<>();
                data.put("phase", "error");
                data.put("errorCode", "RESUME_FAILED");
                data.put("message", e.getMessage() != null ? e.getMessage() : "恢复失败");
                listener.send("error", data);
            }
        } finally {
            try { emitter.complete(); } catch (Exception ignored) {}
        }
    }

    private Map<String, Object> resumeKnowledgeBaseInternalImpl(Long projectId, String projectName,
                                                                   RagCheckpoint checkpoint,
                                                                   ProgressListener progress,
                                                                   String existingDatasetId) {
        ConsoleAuth ca = getConsoleAuth(projectId);
        String baseUrl = getDifyBaseUrl();

        if (checkpoint != null && isStepRetryError(checkpoint.errorCode)) {
            if (ERROR_WORKFLOW_DSL_SYNC_FAILED.equals(checkpoint.errorCode)) {
                progress.status("workflow_sync", "继续执行：重试 DSL 工作流同步");
                Map<String, Object> result = new HashMap<String, Object>();
                if (existingDatasetId == null || existingDatasetId.trim().isEmpty()) {
                    result.put("success", false);
                    result.put("errorCode", ERROR_WORKFLOW_DSL_SYNC_FAILED);
                    result.put("phase", "workflow_sync");
                    result.put("message", "缺少 datasetId，无法重试 DSL 同步");
                    return result;
                }
                Long systemId = resolveSystemId(projectId);
                Map<String, Object> workflowSync = systemId == null
                        ? failedWorkflowSync("缺少系统ID，无法执行系统级工作流隔离同步")
                        : difyWorkflowSyncService.syncProjectDatasetDsl(projectId, systemId, existingDatasetId);
                result.put("success", Boolean.TRUE.equals(workflowSync.get("success")));
                result.put("datasetId", existingDatasetId);
                result.put("workflowSync", workflowSync);
                result.put("phase", "workflow_sync");
                if (!Boolean.TRUE.equals(workflowSync.get("success"))) {
                    result.put("errorCode", ERROR_WORKFLOW_DSL_SYNC_FAILED);
                    result.put("message", String.valueOf(workflowSync.getOrDefault("message", "DSL 同步失败")));
                } else {
                    clearCheckpoint(projectId);
                }
                notifyWorkflowSyncStatus(progress, workflowSync);
                return result;
            }

            progress.status("resume", "继续执行：重试上传与知识库初始化");
            Map<String, Object> result = uploadLocalMdToDifyInternal(projectId, projectName, ca, baseUrl, progress);
            if (Boolean.TRUE.equals(result.get("success"))) {
                clearCheckpoint(projectId);
            } else {
                persistStepFailureCheckpoint(projectId, result);
            }
            return result;
        }

        BuildResult buildResult = buildKnowledgeBaseMd(projectId, projectName, progress, true, checkpoint);
        if (buildResult.isRecoverableError()) {
            Map<String, Object> r = new HashMap<>();
            r.put("success", false);
            r.put("recoverable", true);
            return r;
        }
        String mdContent = buildResult.getMdContent();
        Map<String, Object> result = new HashMap<>();
        if (mdContent == null || mdContent.isEmpty()) {
            result.put("success", false);
            return result;
        }
        if (ca == null) {
            result.put("success", false);
            result.put("message", "Dify 控制台账号未配置或登录失败，无法上传知识库");
            return result;
        }

        // 写入磁盘
        try {
            Path outputDir = Paths.get(uploadFilePath, "kb");
            Files.createDirectories(outputDir);
            Files.write(outputDir.resolve("kb-" + projectId + ".md"), mdContent.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            log.warn("恢复写入 MD 文件失败: {}", e.getMessage());
        }

        String docId = null;
        boolean uploadSucceeded = true;
        String datasetName = buildDatasetNameFromMdFile(projectId);
        Map<String, Object> datasetBody = new HashMap<>();
        datasetBody.put("name", datasetName);
        datasetBody.put("permission", "only_me");
        datasetBody.put("indexing_technique", "high_quality");
        CreateOverrides persisted = loadPersistedCreateConfig(projectId);
        injectEmbeddingModel(datasetBody, persisted);

        DatasetResolution datasetResolution = resolveProjectDatasetId(projectId, baseUrl, ca, datasetBody, progress);
        if (!datasetResolution.success) {
            result.put("success", false);
            String difyErr = datasetResolution.errorMessage == null ? "" : datasetResolution.errorMessage;
            result.put("message", "Dify Dataset 不可用" + (difyErr.isEmpty() ? "" : "：" + difyErr));
            return result;
        }
        existingDatasetId = datasetResolution.datasetId;
        result.put("datasetReused", datasetResolution.reused);
        result.put("datasetResolveSource", datasetResolution.source);
        progress.status("uploading", datasetResolution.reused
                ? "复用本项目已有知识库（" + datasetResolution.sourceLabel() + "），更新文档"
                : "创建知识库并上传文档");

        String oldDocId = getProjectDocId(projectId);
        if (oldDocId != null) {
            deleteCa(baseUrl + "/console/api/datasets/" + existingDatasetId + "/documents/" + oldDocId, ca);
            clearProjectDocId(projectId);
        }
        UploadDocumentResult uploadResult = uploadTextDocument(baseUrl, ca, existingDatasetId, "kb-" + projectId + ".md", mdContent,
                "high_quality", null, persisted, progress);
        docId = uploadResult.docId;
        if (docId == null && uploadResult.errorMessage != null && !uploadResult.errorMessage.isEmpty()) {
            result.put("success", false);
            result.put("errorCode", uploadResult.errorCode == null || uploadResult.errorCode.isEmpty() ? "UPLOAD_MD_FAILED" : uploadResult.errorCode);
            result.put("phase", "uploading");
            result.put("message", uploadResult.errorMessage);
            return result;
        }
        if (docId == null && (uploadResult.errorMessage == null || uploadResult.errorMessage.isEmpty())) {
            log.info("恢复流程上传文档未返回 documentId，但接口未报错，按成功处理 projectId={} datasetId={}", projectId, existingDatasetId);
        }
        if (docId != null) saveProjectDocId(projectId, docId);

        result.put("success", uploadSucceeded);
        result.put("datasetId", existingDatasetId);
        result.put("documentId", docId);
        result.put("sectionCoverage", buildResult.getSectionCoverage());
        result.put("qualityStatus", buildResult.getQualityStatus());
        if (Boolean.TRUE.equals(result.get("success"))) {
            clearCheckpoint(projectId);
        }
        return result;
    }

    private static boolean isFrameworkClass(String name) {
        return name.startsWith("org/springframework/")
                || name.startsWith("org/apache/")
                || name.startsWith("org/hibernate/")
                || name.startsWith("org/slf4j/")
                || name.startsWith("org/aspectj/")
                || name.startsWith("org/objectweb/")
                || name.startsWith("com/sun/")
                || name.startsWith("com/fasterxml/")
                || name.startsWith("com/google/")
                || name.startsWith("io/netty/")
                || name.startsWith("reactor/")
                || name.startsWith("net/bytebuddy/")
                || name.startsWith("javassist/")
                || name.startsWith("sun/")
                || name.startsWith("java/")
                || name.startsWith("javax/")
                || name.startsWith("jakarta/")
                || name.startsWith("ch/qos/")
                || name.startsWith("nonapi/");
    }

    private static final class CreateOverrides {
        private final String projectName;
        private final String text;
        private final String indexingTechnique;
        private final String embeddingModel;
        private final String embeddingProvider;
        private final Map<String, Object> processRule;

        private CreateOverrides(String projectName, String text, String indexingTechnique,
                                String embeddingModel, String embeddingProvider,
                                Map<String, Object> processRule) {
            this.projectName = projectName == null ? "" : projectName;
            this.text = text == null ? "" : text;
            this.indexingTechnique = indexingTechnique == null ? "high_quality" : indexingTechnique;
            this.embeddingModel = embeddingModel == null ? "" : embeddingModel;
            this.embeddingProvider = embeddingProvider == null ? "" : embeddingProvider;
            this.processRule = processRule == null
                    ? new LinkedHashMap<String, Object>()
                    : new LinkedHashMap<String, Object>(processRule);
        }

        public String getProjectName() {
            return projectName;
        }

        public String getText() {
            return text;
        }

        public String getIndexingTechnique() {
            return indexingTechnique;
        }

        public String getEmbeddingModel() {
            return embeddingModel;
        }

        public String getEmbeddingProvider() {
            return embeddingProvider;
        }

        public boolean hasText() {
            return text != null && !text.trim().isEmpty();
        }

        public Map<String, Object> getProcessRule() {
            return new LinkedHashMap<String, Object>(processRule);
        }
    }
}
