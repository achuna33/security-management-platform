package com.codeaudit.code_audit_backend.audit.report;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService;
import com.codeaudit.code_audit_backend.entity.RagBuildCheckpoint;
import com.codeaudit.code_audit_backend.entity.RagBuildHistory;
import com.codeaudit.code_audit_backend.entity.RagKbCreateConfig;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.RagBuildCheckpointRepository;
import com.codeaudit.code_audit_backend.repository.RagBuildHistoryRepository;
import com.codeaudit.code_audit_backend.repository.RagKbCreateConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.utils.FileSystemUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * RAG 残留清理与只读历史。知识库构建已改走 {@link LocalRagIndexService}，
 * 不再调用 LLM 写 MD、不再同步 Dify Dataset。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class RagKnowledgeBaseService {

    private static final long CHECKPOINT_EXPIRY_MS = 24L * 60 * 60 * 1000;

    private final RagBuildHistoryRepository ragBuildHistoryRepository;
    private final RagBuildCheckpointRepository ragBuildCheckpointRepository;
    private final RagKbCreateConfigRepository ragKbCreateConfigRepository;
    private final ProjectRepository projectRepository;
    private final LocalRagIndexService localRagIndexService;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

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

    public static class RagCheckpoint {
        public List<Integer> completedRounds = new ArrayList<Integer>();
        public String cumulativeSummary = "";
        public String projectScale = "SMALL";
        public int failedAtRound = -1;
        public String errorCode = "";
        public long timestamp = System.currentTimeMillis();
    }

    public RagCheckpoint loadCheckpoint(Long projectId) {
        try {
            Optional<RagBuildCheckpoint> opt = ragBuildCheckpointRepository.findByProjectId(projectId);
            if (!opt.isPresent()) {
                return null;
            }
            RagBuildCheckpoint row = opt.get();
            RagCheckpoint cp = new RagCheckpoint();
            JSONArray rounds = JSON.parseArray(row.getCompletedRoundsJson());
            if (rounds != null) {
                for (int i = 0; i < rounds.size(); i++) {
                    cp.completedRounds.add(rounds.getIntValue(i));
                }
            }
            cp.cumulativeSummary = row.getCumulativeSummary() == null ? "" : row.getCumulativeSummary();
            cp.projectScale = row.getProjectScale() == null ? "SMALL" : row.getProjectScale();
            cp.failedAtRound = row.getFailedAtRound() == null ? -1 : row.getFailedAtRound();
            cp.errorCode = row.getErrorCode() == null ? "" : row.getErrorCode();
            cp.timestamp = row.getCheckpointTime() == null ? 0L : row.getCheckpointTime();
            if (System.currentTimeMillis() - cp.timestamp > CHECKPOINT_EXPIRY_MS) {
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
    }

    public void clearMdReady(Long projectId) {
        if (projectId == null || projectId <= 0) {
            return;
        }
        try {
            Project project = projectRepository.findById(projectId).orElse(null);
            if (project == null) {
                return;
            }
            project.setKbMdReady(false);
            projectRepository.save(project);
        } catch (Exception e) {
            log.warn("清除 MD ready 失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    public void saveCreateConfig(Long projectId, String projectName, String indexingTechnique,
                                 String embeddingModel, String embeddingProvider, String processRuleJson) {
        if (projectId == null) {
            return;
        }
        RagKbCreateConfig row = ragKbCreateConfigRepository.findByProjectId(projectId).orElse(new RagKbCreateConfig());
        row.setProjectId(projectId);
        row.setProjectName(projectName);
        row.setIndexingTechnique(indexingTechnique == null || indexingTechnique.trim().isEmpty()
                ? "high_quality" : indexingTechnique);
        row.setEmbeddingModel(embeddingModel);
        row.setEmbeddingProvider(embeddingProvider);
        row.setProcessRuleJson(processRuleJson);
        row.setLastUsedAt(new java.util.Date());
        ragKbCreateConfigRepository.save(row);
    }

    public void purgeProjectKnowledgeResources(Long projectId) {
        if (projectId == null) {
            return;
        }
        try {
            localRagIndexService.delete(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 删除本地索引失败 projectId={}: {}", projectId, e.getMessage());
        }
        try {
            clearCheckpoint(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 清理断点失败 projectId={}: {}", projectId, e.getMessage());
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
        try {
            clearMdReady(projectId);
        } catch (Exception e) {
            log.warn("[RAG] 清除 MD ready 失败 projectId={}: {}", projectId, e.getMessage());
        }
        FileSystemUtils.deleteRecursively(Paths.get(uploadFilePath, "kb", "kb-" + projectId + ".md"));
        log.info("[RAG] purged local knowledge resources projectId={}", projectId);
    }
}
