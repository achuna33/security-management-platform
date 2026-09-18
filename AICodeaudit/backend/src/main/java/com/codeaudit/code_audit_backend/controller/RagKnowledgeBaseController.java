package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndex;
import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.LinkedHashMap;
import java.util.List;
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
    private final LocalRagIndexService localRagIndexService;
    private final RagRetriever ragRetriever;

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
        Map<String, Object> result = new LinkedHashMap<>();
        LocalRagIndex index = localRagIndexService.status(projectId);
        boolean exists = index != null && index.getChunkCount() > 0;
        result.put("paused", false);
        result.put("engine", "LOCAL");
        result.put("exists", exists);
        result.put("datasetId", exists ? "local-" + projectId : null);
        result.put("documentCount", exists ? index.getChunkCount() : 0);
        result.put("fileCount", exists ? index.getFileCount() : 0);
        result.put("updatedAt", exists ? index.getUpdatedAt() : null);
        result.put("embeddingSource", exists ? index.getEmbeddingSource() : null);
        result.put("embeddingModel", exists ? index.getEmbeddingModel() : null);
        result.put("message", exists ? "本地知识库索引已就绪（关键词 + 同源 embedding）" : "尚未构建本地知识库索引");
        return ResponseEntity.ok(result);
    }

    @GetMapping("/search")
    public ResponseEntity<Map<String, Object>> search(@RequestParam Long projectId,
                                                      @RequestParam String q,
                                                      @RequestParam(defaultValue = "5") int topK) {
        List<RagHit> hits = ragRetriever.retrieve(new RagQuery(projectId, q, topK, 0.05d));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("hits", hits);
        body.put("count", hits.size());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/history")
    public ResponseEntity<java.util.List<Map<String, Object>>> getHistory(@RequestParam Long projectId,
                                                                          @RequestParam(defaultValue = "20") int limit) {
        return ResponseEntity.ok(ragService.getBuildHistory(projectId, limit));
    }

    @PostMapping("/create")
    public ResponseEntity<Map<String, Object>> create(@RequestParam Long projectId,
                                                       @RequestParam(defaultValue = "") String projectName) {
        return buildNow(projectId);
    }

    @PostMapping("/rebuild")
    public ResponseEntity<Map<String, Object>> rebuild(@RequestParam Long projectId,
                                                        @RequestParam(defaultValue = "") String projectName) {
        return buildNow(projectId);
    }

    @GetMapping(value = "/create-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter createStream(@RequestParam Long projectId,
                                   @RequestParam(defaultValue = "") String projectName) {
        return indexStream(projectId);
    }

    @GetMapping("/create-preview")
    public ResponseEntity<Map<String, Object>> createPreview(@RequestParam Long projectId,
                                                             @RequestParam(defaultValue = "") String projectName) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("fileCount", localRagIndexService.previewFileCount(projectId));
        body.put("engine", "LOCAL");
        body.put("message", "将扫描项目制品中的源码/文档并建立本地关键词索引，不上传 Dify");
        return ResponseEntity.ok(body);
    }

    @PostMapping("/create-config")
    public ResponseEntity<Map<String, Object>> saveCreateConfig(@RequestBody CreateConfigRequest request) {
        Long projectId = request != null ? request.getProjectId() : null;
        String ruleJson = null;
        if (request != null && request.getProcessRule() != null) {
            ruleJson = com.alibaba.fastjson2.JSON.toJSONString(request.getProcessRule());
        }
        ragService.saveCreateConfig(projectId,
                request != null ? request.getProjectName() : null,
                request != null ? request.getIndexingTechnique() : null,
                request != null ? request.getEmbeddingModel() : null,
                request != null ? request.getEmbeddingProvider() : null,
                ruleJson);
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("success", true);
        ok.put("message", "已保存本地检索权重，创建/重建后按该配置检索");
        return ResponseEntity.ok(ok);
    }

    @GetMapping(value = "/rebuild-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter rebuildStream(@RequestParam Long projectId,
                                    @RequestParam(defaultValue = "") String projectName) {
        return indexStream(projectId);
    }

    @DeleteMapping("/delete")
    public ResponseEntity<Map<String, Object>> delete(@RequestParam Long projectId) {
        boolean deleted = localRagIndexService.delete(projectId);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("deleted", deleted);
        return ResponseEntity.ok(result);
    }

    @GetMapping(value = "/upload-stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter uploadStream(@RequestParam Long projectId,
                                   @RequestParam(defaultValue = "") String projectName) {
        return indexStream(projectId);
    }

    @PostMapping("/sync-workflow-dsl")
    public ResponseEntity<Map<String, Object>> syncWorkflowDsl(@RequestParam Long projectId) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("attempted", false);
        result.put("message", "本地 RAG 无需同步 DSL");
        return ResponseEntity.ok(result);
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
        return indexStream(projectId);
    }

    private ResponseEntity<Map<String, Object>> buildNow(Long projectId) {
        try {
            LocalRagIndex index = localRagIndexService.build(projectId, null);
            Map<String, Object> ok = new LinkedHashMap<>();
            ok.put("success", true);
            ok.put("chunkCount", index.getChunkCount());
            ok.put("fileCount", index.getFileCount());
            return ResponseEntity.ok(ok);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(error(e.getMessage()));
        }
    }

    private SseEmitter indexStream(final Long projectId) {
        final SseEmitter emitter = new SseEmitter(ragStreamTimeoutMs);
        final ScheduledFuture<?> hbTask = startHeartbeat(emitter);
        emitter.onCompletion(() -> stopHeartbeat(hbTask));
        emitter.onTimeout(() -> stopHeartbeat(hbTask));
        emitter.onError((e) -> stopHeartbeat(hbTask));
        RAG_STREAM_EXECUTOR.submit(new Runnable() {
            @Override
            public void run() {
                try {
                    localRagIndexService.build(projectId, new LocalRagIndexService.ProgressListener() {
                        @Override
                        public void status(String status, String message) {
                            sendNamed(emitter, "status", statusPayload(status, message));
                        }

                        @Override
                        public void progress(int percentage, String message) {
                            Map<String, Object> p = new LinkedHashMap<>();
                            p.put("percentage", percentage);
                            p.put("message", message);
                            sendNamed(emitter, "progress", p);
                        }
                    });
                    Map<String, Object> done = new LinkedHashMap<>();
                    done.put("qualityStatus", "COMPLETE");
                    done.put("roundsUsed", 1);
                    done.put("engine", "LOCAL");
                    sendNamed(emitter, "done", done);
                    emitter.complete();
                } catch (Exception e) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("message", e.getMessage());
                    err.put("errorCode", "LOCAL_RAG_INDEX_FAILED");
                    sendNamed(emitter, "error", err);
                    emitter.complete();
                }
            }
        });
        return emitter;
    }

    private Map<String, Object> statusPayload(String status, String message) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("status", status);
        d.put("message", message);
        return d;
    }

    private void sendNamed(SseEmitter emitter, String name, Map<String, Object> payload) {
        try {
            emitter.send(SseEmitter.event().name(name).data(payload));
        } catch (Exception ignored) {
        }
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
