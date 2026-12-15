package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import javax.persistence.EntityManagerFactory;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 项目知识按项目删除的事务边界——真实的仓储代理、真实的事务管理器、H2。
 *
 * <p>调用方是项目删除的「提交后清理」（{@code ProjectServiceImpl#runPurgeAfterCommit} 注册的事务回调）：
 * 回调执行时原事务已经提交，实体管理器却要到回调返回之后才解绑。仓储方法上默认的 {@code REQUIRED}
 * 会并入这个不会再提交的事务，JPQL 删除随即抛 {@code TransactionRequiredException}（真机验收时发现：
 * 删除项目后知识行原样留下，只有一行告警）。{@link KnowledgeRepositoryQueryTest} 在测试自己开的
 * 资源级事务里调用，覆盖不到这一层。</p>
 */
class KnowledgeRepositoryTransactionTest {

    private static AnnotationConfigApplicationContext context;
    private static ProjectKnowledgeRepository repository;
    private static TransactionTemplate transaction;

    @BeforeAll
    static void openContext() {
        context = new AnnotationConfigApplicationContext(Config.class);
        repository = context.getBean(ProjectKnowledgeRepository.class);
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
        transaction.executeWithoutResult(status -> repository.deleteAll());
    }

    @Test
    void deleteCommitsWhenTheCallerHasNoTransaction() {
        repository.save(row(7L, "鉴权控制注册汇总"));
        repository.save(row(8L, "别的项目的知识"));

        assertEquals(1, repository.deleteByProjectId(7L));

        assertEquals(Long.valueOf(8L), repository.findAll().get(0).getProjectId());
    }

    @Test
    void deleteCommitsFromThePostCommitCallbackOfAnotherTransaction() {
        repository.save(row(7L, "鉴权控制注册汇总"));
        repository.save(row(7L, "登录拦截器注册位置"));
        repository.save(row(8L, "别的项目的知识"));
        final int[] deleted = new int[]{-1};

        transaction.executeWithoutResult(status ->
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCompletion(int status) {
                        // 项目删除的清理就跑在这个位置：原事务已提交，实体管理器尚未解绑。
                        // 这里抛出的异常会被 Spring 吞掉只记日志，所以用返回值判定
                        deleted[0] = repository.deleteByProjectId(7L);
                    }
                }));

        assertEquals(2, deleted[0], "提交后回调里的删除必须在自己的新事务里执行并提交");
        assertEquals(1L, repository.count());
        assertEquals(Long.valueOf(8L), repository.findAll().get(0).getProjectId());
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
     * 最小容器：H2 + 只托管 ProjectKnowledge 一个实体 + 一个仓储 + 事务管理。
     * 仓储包里有几百个接口，排除掉除被测仓储以外的全部，免得它们各自的实体都要在场。
     * 仓储代理与事务管理走 Spring 的真实装配（与应用里一致），数据库沿用现有 H2 用例的启动方式。
     */
    @Configuration
    @EnableTransactionManagement
    @EnableJpaRepositories(basePackageClasses = ProjectKnowledgeRepository.class,
            entityManagerFactoryRef = "entityManagerFactory", transactionManagerRef = "transactionManager",
            excludeFilters = @ComponentScan.Filter(type = FilterType.REGEX,
                    pattern = "(?!com\\.codeaudit\\.code_audit_backend\\.repository\\.ProjectKnowledgeRepository$).*"))
    static class Config {

        @Bean(destroyMethod = "close")
        EntityManagerFactory entityManagerFactory() {
            // 与 Spring 的 @Configuration 同名，这里用全限定名
            return (EntityManagerFactory) new org.hibernate.cfg.Configuration()
                    .addAnnotatedClass(ProjectKnowledge.class)
                    .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                    .setProperty("hibernate.connection.url",
                            "jdbc:h2:mem:knowledge_delete_tx;MODE=MySQL;DB_CLOSE_DELAY=-1")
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
