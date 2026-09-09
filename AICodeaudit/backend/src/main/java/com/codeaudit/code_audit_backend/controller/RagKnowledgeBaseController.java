package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@RestController
@RequestMapping("/api/ai-audit/rag")
@RequiredArgsConstructor
@Slf4j
public class RagKnowledgeBaseController {

    private final RagKnowledgeBaseService ragService;

    @Value("${rag.stream.timeout.ms:1800000}")
    private long ragStreamTimeoutMs;

    @Value("${rag.upload.stream.timeout.ms:600000}")
    private long ragUploadStreamTimeoutMs;

    private static final AtomicInteger RAG_THREAD_COUNT = new AtomicInteger();
    private static final ExecutorService RAG_STREAM_EXECUTOR = Executors.newFixedThreadPool(
            Math.max(4, Runtime.getRuntime().availableProcessors() * 2),
            r -> {
                Thread t = new Thread(r, "rag-stream-" + RAG_THREAD_COUNT.incrementAndGet());
                t.setDaemon(true);
                return t;
            });
    private static final ScheduledExecutorService HB_SCHEDULER = Executors.newScheduledThreadPool(2, r -> {
        Thread t = new Thread(r, "rag-hb"); t.setDaemon(true); return t;
    });

    private ScheduledFuture<?> startHeartbeat(SseEmitter emitter) {
        return HB_SCHEDULER.scheduleAtFixedRate(() -> {
            try {
                Map<String, Object> hb = new LinkedHashMap<>();
                hb.put("ts", System.currentTimeMillis());
                emitter.send(SseEmitter.event().name("heartbeat").data(hb));
            } catch (Exception ignored) {}
        }, 15, 15, TimeUnit.SECONDS);
    }

    private void stopHeartbeat(ScheduledFuture<?> task) {
        if (task != null && !task.isCancelled()) task.cancel(true);
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getStatus(@RequestParam Long projectId) {
        Map<String, Object> result = ragService.getKnowledgeBaseStatus(projectId);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/history")
    public ResponseEntity<java.util.List<Map<String, Object>>> getHistory(@RequestParam Long projectId,
                                                                          @RequestParam(defaultValue = "20") int limit) {
        return ResponseEntity.ok(ragService.getBuildHistory(projectId, limit));
    }

    @PostMapping("/create")
    public ResponseEntity<Map<String, Object>> create(@RequestParam Long projectId,
                                                       @RequestParam(defaultValue = "") String projectName) {
        log.info("创建RAG知识库 projectId={}", projectId);
        Map<String, Object> result = ragService.createKnowledgeBase(projectId, projectName);
        return ResponseEntity.ok(result);
    }

    @PostMapping("/rebuild")
    public ResponseEntity<Map<String, Object>> rebuild(@RequestParam Long projectId,
                                                        @RequestParam(defaultValue = "") String projectName) {
        log.info("重建RAG知识库 projectId={}", projectId);
        Map<String, Object> result = ragService.rebuildKnowledgeBase(projectId, projectName);
        return ResponseEntity.ok(result);
    }

    @GetMapping(value = "/create-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter createStream(@RequestParam Long projectId,
                                   @RequestParam(defaultValue = "") String projectName) {
        log.info("流式创建RAG知识库 projectId={}", projectId);
        SseEmitter emitter = new SseEmitter(ragStreamTimeoutMs);
        ScheduledFuture<?> hbTask = startHeartbeat(emitter);
        emitter.onCompletion(() -> stopHeartbeat(hbTask));
        emitter.onTimeout(() -> stopHeartbeat(hbTask));
        emitter.onError((e) -> stopHeartbeat(hbTask));
        RAG_STREAM_EXECUTOR.submit(() -> {
            try {
                ragService.createKnowledgeBaseStream(projectId, projectName, emitter);
            } catch (Exception e) {
                log.error("流式创建知识库异常 projectId={}: {}", projectId, e.getMessage(), e);
            }
        });
        return emitter;
    }

    @GetMapping("/create-preview")
    public ResponseEntity<Map<String, Object>> createPreview(@RequestParam Long projectId,
                                                             @RequestParam(defaultValue = "") String projectName) {
        return ResponseEntity.ok(ragService.getCreatePreview(projectId, projectName));
    }

    @PostMapping("/create-config")
    public ResponseEntity<Map<String, Object>> saveCreateConfig(@RequestBody CreateConfigRequest request) {
        if (request == null || request.getProjectId() == null) {
            return ResponseEntity.badRequest().body(error("projectId 不能为空"));
        }
        Map<String, Object> processRule = request.getProcessRule();
        if (processRule == null) {
            processRule = new LinkedHashMap<>();
            processRule.put("mode", "automatic");
        }
        ragService.savePendingCreateConfig(
                request.getProjectId(),
                request.getProjectName() == null ? "" : request.getProjectName(),
                request.getText(),
                request.getIndexingTechnique(),
                request.getEmbeddingModel(),
                request.getEmbeddingProvider(),
                processRule
        );
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("success", true);
        return ResponseEntity.ok(ok);
    }

    @GetMapping(value = "/rebuild-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter rebuildStream(@RequestParam Long projectId,
                                    @RequestParam(defaultValue = "") String projectName) {
        log.info("流式重建RAG知识库 projectId={}", projectId);
        SseEmitter emitter = new SseEmitter(ragStreamTimeoutMs);
        ScheduledFuture<?> hbTask = startHeartbeat(emitter);
        emitter.onCompletion(() -> stopHeartbeat(hbTask));
        emitter.onTimeout(() -> stopHeartbeat(hbTask));
        emitter.onError((e) -> stopHeartbeat(hbTask));
        RAG_STREAM_EXECUTOR.submit(() -> {
            try {
                ragService.rebuildKnowledgeBaseStream(projectId, projectName, emitter);
            } catch (Exception e) {
                log.error("流式重建知识库异常 projectId={}: {}", projectId, e.getMessage(), e);
            }
        });
        return emitter;
    }

    @DeleteMapping("/delete")
    public ResponseEntity<Map<String, Object>> delete(@RequestParam Long projectId) {
        log.info("删除RAG知识库 projectId={}", projectId);
        Map<String, Object> result = ragService.deleteKnowledgeBase(projectId);
        return ResponseEntity.ok(result);
    }

    @GetMapping(value = "/upload-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter uploadStream(@RequestParam Long projectId,
                                   @RequestParam(defaultValue = "") String projectName) {
        log.info("仅上传MD到Dify projectId={}", projectId);
        SseEmitter emitter = new SseEmitter(ragUploadStreamTimeoutMs);
        ScheduledFuture<?> hbTask = startHeartbeat(emitter);
        emitter.onCompletion(() -> stopHeartbeat(hbTask));
        emitter.onTimeout(() -> stopHeartbeat(hbTask));
        emitter.onError((e) -> stopHeartbeat(hbTask));
        RAG_STREAM_EXECUTOR.submit(() -> {
            try {
                ragService.uploadMdToDifyStream(projectId, projectName, emitter);
            } catch (Exception e) {
                log.error("上传MD到Dify异常 projectId={}: {}", projectId, e.getMessage(), e);
            }
        });
        return emitter;
    }

    /**
     * 将项目中保存的 datasetId 回填到 DSL 的 knowledge-retrieval 并导入/发布到 Dify（项目级 app）。
     */
    @PostMapping("/sync-workflow-dsl")
    public ResponseEntity<Map<String, Object>> syncWorkflowDsl(@RequestParam Long projectId) {
        log.info("手动同步知识库到 DSL 工作流 projectId={}", projectId);
        return ResponseEntity.ok(ragService.syncKnowledgeWorkflowDsl(projectId));
    }

    @DeleteMapping("/md-ready")
    public ResponseEntity<Map<String, Object>> clearMdReady(@RequestParam Long projectId) {
        ragService.clearMdReady(projectId);
        Map<String, Object> result = new java.util.LinkedHashMap<>();
        result.put("success", true);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/checkpoint")
    public ResponseEntity<Map<String, Object>> getCheckpoint(@RequestParam Long projectId) {
        com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService.RagCheckpoint cp =
                ragService.loadCheckpoint(projectId);
        Map<String, Object> result = new java.util.LinkedHashMap<>();
        if (cp == null) {
            result.put("exists", false);
            return ResponseEntity.ok(result);
        }
        result.put("exists", true);
        result.put("completedRounds", cp.completedRounds);
        result.put("failedAtRound", cp.failedAtRound);
        result.put("errorCode", cp.errorCode);
        result.put("projectScale", cp.projectScale);
        result.put("timestamp", cp.timestamp);
        return ResponseEntity.ok(result);
    }

    @DeleteMapping("/checkpoint")
    public ResponseEntity<Map<String, Object>> clearCheckpoint(@RequestParam Long projectId) {
        ragService.clearCheckpoint(projectId);
        Map<String, Object> result = new java.util.LinkedHashMap<>();
        result.put("success", true);
        return ResponseEntity.ok(result);
    }

    @GetMapping(value = "/resume-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter resumeStream(@RequestParam Long projectId,
                                   @RequestParam(defaultValue = "") String projectName) {
        log.info("从断点恢复RAG知识库构建 projectId={}", projectId);
        SseEmitter emitter = new SseEmitter(ragStreamTimeoutMs);
        ScheduledFuture<?> hbTask = startHeartbeat(emitter);
        emitter.onCompletion(() -> stopHeartbeat(hbTask));
        emitter.onTimeout(() -> stopHeartbeat(hbTask));
        emitter.onError((e) -> stopHeartbeat(hbTask));
        RAG_STREAM_EXECUTOR.submit(() -> {
            try {
                ragService.resumeKnowledgeBaseStream(projectId, projectName, emitter);
            } catch (Exception e) {
                log.error("断点恢复异常 projectId={}: {}", projectId, e.getMessage(), e);
            }
        });
        return emitter;
    }

    private Map<String, Object> error(String message) {
        return ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null);
    }

    public static class CreateConfigRequest {
        private Long projectId;
        private String projectName;
        private String text;
        private String indexingTechnique;
        private String embeddingModel;
        private String embeddingProvider;
        private Map<String, Object> processRule;

        public Long getProjectId() { return projectId; }
        public void setProjectId(Long projectId) { this.projectId = projectId; }
        public String getProjectName() { return projectName; }
        public void setProjectName(String projectName) { this.projectName = projectName; }
        public String getText() { return text; }
        public void setText(String text) { this.text = text; }
        public String getIndexingTechnique() { return indexingTechnique; }
        public void setIndexingTechnique(String indexingTechnique) { this.indexingTechnique = indexingTechnique; }
        public String getEmbeddingModel() { return embeddingModel; }
        public void setEmbeddingModel(String embeddingModel) { this.embeddingModel = embeddingModel; }
        public String getEmbeddingProvider() { return embeddingProvider; }
        public void setEmbeddingProvider(String embeddingProvider) { this.embeddingProvider = embeddingProvider; }
        public Map<String, Object> getProcessRule() { return processRule; }
        public void setProcessRule(Map<String, Object> processRule) { this.processRule = processRule; }
    }
}
