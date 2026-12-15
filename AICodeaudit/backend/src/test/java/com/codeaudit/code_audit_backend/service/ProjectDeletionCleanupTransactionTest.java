package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStore;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.FilterType;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import javax.persistence.EntityManagerFactory;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 项目删除的提交后清理的事务边界——真实的仓储代理、真实的事务管理器、H2。
 *
 * <p>调用方是项目行事务的 {@code afterCompletion} 回调：原事务已经提交，实体管理器却要到回调返回之后才解绑。
 * 仓储上默认的 {@code REQUIRED} 会并入这个不会再提交的事务，删除落不了库。清理服务把每个动数据库的步骤
 * 各包进一个新事务；去掉这层包装（第一个用例的反例）就回到修复前的行为。</p>
 */
class ProjectDeletionCleanupTransactionTest {

    private static AnnotationConfigApplicationContext context;
    private static ProjectDeletionProbeRepository probe;
    private static TransactionTemplate transaction;

    @BeforeAll
    static void openContext() {
        context = new AnnotationConfigApplicationContext(Config.class);
        probe = context.getBean(ProjectDeletionProbeRepository.class);
        transaction = new TransactionTemplate(context.getBean(PlatformTransactionManager.class));
    }

    @AfterAll
    static void closeContext() {
        if (context != null) {
            context.close();
        }
    }

    @AfterEach
    void clearRows() {
        transaction.executeWithoutResult(status -> probe.deleteAll());
    }

    @Test
    void rowsAreDeletedWhenTheCleanupRunsFromThePostCommitCallback() {
        probe.save(row(7L, "清理步骤一"));
        probe.save(row(7L, "清理步骤二"));
        ProjectDeletionCleanupService cleanup = cleanupWithTransactionManager(true);

        runFromPostCommitCallback(() -> cleanup.purgeProjectArtifacts(7L));

        assertEquals(0L, probe.count(), "提交后回调里的删除必须在自己的新事务里执行并提交");
    }

    @Test
    void rowsStayBehindWhenTheStepsRunInsideTheFinishedTransaction() {
        // 修复前的行为：步骤直接跑在已结束的事务里，删除被吞成一行告警，数据原样留下
        probe.save(row(7L, "清理步骤一"));
        ProjectDeletionCleanupService cleanup = cleanupWithTransactionManager(false);

        runFromPostCommitCallback(() -> cleanup.purgeProjectArtifacts(7L));

        assertEquals(1L, probe.count());
    }

    /** 把动作放到项目删除清理实际所在的位置：事务已提交、资源尚未解绑。 */
    private static void runFromPostCommitCallback(final Runnable action) {
        transaction.executeWithoutResult(status ->
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCompletion(int status) {
                        action.run();
                    }
                }));
    }

    /** 审计报告这一步指向探针仓储（删除方法与真实仓储同一形态：默认并入当前事务），其余依赖都是桩。 */
    private static ProjectDeletionCleanupService cleanupWithTransactionManager(boolean withTransactionManager) {
        AuditReportRepository reports = mock(AuditReportRepository.class);
        doAnswer(invocation -> {
            probe.deleteByProjectId(invocation.getArgument(0));
            return null;
        }).when(reports).deleteByProjectId(anyLong());
        ContentBlobStoreFactory blobStoreFactory = mock(ContentBlobStoreFactory.class);
        when(blobStoreFactory.active()).thenReturn(mock(ContentBlobStore.class));
        ProjectDeletionCleanupService cleanup = new ProjectDeletionCleanupService(
                mock(RagKnowledgeBaseService.class), mock(UploadStorageCleanupService.class),
                mock(AiChatSessionRepository.class), mock(AiAuditBatchJobRepository.class), reports,
                mock(CPGParserEngine.class), mock(AiAuditRuntimeCacheService.class),
                mock(SecurityAgentFindingRepository.class), mock(SecurityAgentRunRepository.class),
                mock(SecurityAgentVerifyJobRepository.class), mock(SecurityAgentVerificationResultRepository.class),
                mock(CodeStoreSourceFileRepository.class), mock(CodeStoreMethodBlockRepository.class),
                mock(CodeStoreImportStateRepository.class), blobStoreFactory);
        ReflectionTestUtils.setField(cleanup, "transactionManager",
                withTransactionManager ? context.getBean(PlatformTransactionManager.class) : null);
        return cleanup;
    }

    private static ProjectKnowledge row(Long projectId, String title) {
        ProjectKnowledge row = new ProjectKnowledge();
        row.setProjectId(projectId);
        row.setKind(ProjectKnowledge.Kind.AUTHZ_CONTROL);
        row.setTitle(title);
        row.setContent("制品内提取到鉴权控制注册 1 条");
        row.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);
        row.setStatus(ProjectKnowledge.Status.ACTIVE);
        row.setCreatedAt(LocalDateTime.now());
        row.setUpdatedAt(LocalDateTime.now());
        return row;
    }

    /**
     * 最小容器：H2 + 只托管 ProjectKnowledge 一个实体 + 探针仓储 + 事务管理（装配方式与应用一致）。
     */
    @Configuration
    @EnableTransactionManagement
    @EnableJpaRepositories(basePackageClasses = ProjectDeletionProbeRepository.class,
            entityManagerFactoryRef = "entityManagerFactory", transactionManagerRef = "transactionManager",
            excludeFilters = @ComponentScan.Filter(type = FilterType.REGEX,
                    pattern = "(?!com\\.codeaudit\\.code_audit_backend\\.service\\."
                            + "ProjectDeletionProbeRepository$).*"))
    static class Config {

        @Bean(destroyMethod = "close")
        EntityManagerFactory entityManagerFactory() {
            // 与 Spring 的 @Configuration 同名，这里用全限定名
            return (EntityManagerFactory) new org.hibernate.cfg.Configuration()
                    .addAnnotatedClass(ProjectKnowledge.class)
                    .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                    .setProperty("hibernate.connection.url",
                            "jdbc:h2:mem:project_deletion_cleanup_tx;MODE=MySQL;DB_CLOSE_DELAY=-1")
                    .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                    .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                    .buildSessionFactory();
        }

        @Bean
        PlatformTransactionManager transactionManager() {
            return new JpaTransactionManager(entityManagerFactory());
        }
    }
}
