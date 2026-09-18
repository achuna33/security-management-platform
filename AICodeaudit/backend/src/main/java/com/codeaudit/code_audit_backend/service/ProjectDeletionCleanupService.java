package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 删除项目时统一清理：上传落地文件、本地 RAG 索引、AI 对话历史及相关库表。
 */
@Service
public class ProjectDeletionCleanupService {

    private static final Logger log = LoggerFactory.getLogger(ProjectDeletionCleanupService.class);

    private final RagKnowledgeBaseService ragKnowledgeBaseService;
    private final UploadStorageCleanupService uploadStorageCleanupService;
    private final AiChatSessionRepository aiChatSessionRepository;
    private final AiAuditBatchJobRepository aiAuditBatchJobRepository;
    private final AuditReportRepository auditReportRepository;
    private final CPGParserEngine cpgParserEngine;
    private final AiAuditRuntimeCacheService aiAuditRuntimeCacheService;
    private final SecurityAgentFindingRepository securityAgentFindingRepository;
    private final SecurityAgentRunRepository securityAgentRunRepository;
    private final SecurityAgentVerifyJobRepository securityAgentVerifyJobRepository;
    private final SecurityAgentVerificationResultRepository securityAgentVerificationResultRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository codeStoreSourceFileRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository codeStoreMethodBlockRepository;
    private final com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository codeStoreImportStateRepository;
    private final com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory codeStoreBlobStoreFactory;

    public ProjectDeletionCleanupService(RagKnowledgeBaseService ragKnowledgeBaseService,
                                         UploadStorageCleanupService uploadStorageCleanupService,
                                         AiChatSessionRepository aiChatSessionRepository,
                                         AiAuditBatchJobRepository aiAuditBatchJobRepository,
                                         AuditReportRepository auditReportRepository,
                                         CPGParserEngine cpgParserEngine,
                                         AiAuditRuntimeCacheService aiAuditRuntimeCacheService,
                                         SecurityAgentFindingRepository securityAgentFindingRepository,
                                         SecurityAgentRunRepository securityAgentRunRepository,
                                         SecurityAgentVerifyJobRepository securityAgentVerifyJobRepository,
                                         SecurityAgentVerificationResultRepository securityAgentVerificationResultRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository codeStoreSourceFileRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository codeStoreMethodBlockRepository,
                                         com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository codeStoreImportStateRepository,
                                         com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory codeStoreBlobStoreFactory) {
        this.ragKnowledgeBaseService = ragKnowledgeBaseService;
        this.uploadStorageCleanupService = uploadStorageCleanupService;
        this.aiChatSessionRepository = aiChatSessionRepository;
        this.aiAuditBatchJobRepository = aiAuditBatchJobRepository;
        this.auditReportRepository = auditReportRepository;
        this.cpgParserEngine = cpgParserEngine;
        this.aiAuditRuntimeCacheService = aiAuditRuntimeCacheService;
        this.securityAgentFindingRepository = securityAgentFindingRepository;
        this.securityAgentRunRepository = securityAgentRunRepository;
        this.securityAgentVerifyJobRepository = securityAgentVerifyJobRepository;
        this.securityAgentVerificationResultRepository = securityAgentVerificationResultRepository;
        this.codeStoreSourceFileRepository = codeStoreSourceFileRepository;
        this.codeStoreMethodBlockRepository = codeStoreMethodBlockRepository;
        this.codeStoreImportStateRepository = codeStoreImportStateRepository;
        this.codeStoreBlobStoreFactory = codeStoreBlobStoreFactory;
    }

    /**
     * 在项目数据库行删除前调用；各子步骤失败仅记日志，不阻断删项目。
     */
    public void purgeProjectArtifacts(Long projectId) {
        if (projectId == null) {
            return;
        }
        ragKnowledgeBaseService.purgeProjectKnowledgeResources(projectId);
        uploadStorageCleanupService.purgeProjectStorage(projectId);
        purgeNeo4jGraphData(projectId);
        purgeAuditReports(projectId);
        purgeAiChatHistory(projectId);
        purgeAiAuditBatchJobs(projectId);
        purgeSecurityAgentData(projectId);
        purgeCodeStore(projectId);
        aiAuditRuntimeCacheService.evictProject(projectId);
        log.info("[ProjectDeletion] completed artifact purge projectId={}", projectId);
    }

    /** 补码内容库:索引三表 + blob 正文按项目前缀清空(纯派生物,删序 DB 行→对象,§11)。 */
    private void purgeCodeStore(Long projectId) {
        try {
            codeStoreSourceFileRepository.deleteByProjectId(projectId);
            codeStoreMethodBlockRepository.deleteByProjectId(projectId);
            // deleteById 对不存在的行抛 EmptyResultDataAccessException 且会把已加入的
            // 外层事务标记 rollback-only（catch 住也回滚）——先探存在性再删
            if (codeStoreImportStateRepository.existsById(projectId)) {
                codeStoreImportStateRepository.deleteById(projectId);
            }
            codeStoreBlobStoreFactory.active().deleteProject(projectId);
            log.info("[ProjectDeletion] purged code store projectId={}", projectId);
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 清理补码内容库失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private void purgeNeo4jGraphData(Long projectId) {
        try {
            cpgParserEngine.clearCPG(projectId);
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 清理 Neo4j 图数据失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private void purgeAuditReports(Long projectId) {
        try {
            auditReportRepository.deleteByProjectId(projectId);
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 删除审计报告失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private void purgeAiChatHistory(Long projectId) {
        try {
            List<AiChatSession> sessions = aiChatSessionRepository.findByProjectId(projectId);
            java.util.List<String> sessionKeys = new java.util.ArrayList<>();
            for (AiChatSession session : sessions) {
                if (session.getId() != null) {
                    sessionKeys.add(String.valueOf(session.getId()));
                }
            }
            aiAuditRuntimeCacheService.evictSessionQueues(sessionKeys);
            aiChatSessionRepository.deleteByProjectId(projectId);
            log.info("[ProjectDeletion] deleted ai chat sessions projectId={} count={}", projectId, sessions.size());
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 删除 AI 对话历史失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private void purgeAiAuditBatchJobs(Long projectId) {
        try {
            aiAuditBatchJobRepository.deleteByProjectId(projectId);
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 删除 AI 批量审计任务失败 projectId={}: {}", projectId, e.getMessage());
        }
    }

    private void purgeSecurityAgentData(Long projectId) {
        try {
            securityAgentVerificationResultRepository.deleteByProjectId(projectId);
            securityAgentVerifyJobRepository.deleteByProjectId(projectId);
            securityAgentFindingRepository.deleteByProjectId(projectId);
            securityAgentRunRepository.deleteByProjectId(projectId);
        } catch (Exception e) {
            log.warn("[ProjectDeletion] 删除 Security Agent 数据失败 projectId={}: {}",
                    projectId, e.getMessage());
        }
    }
}
