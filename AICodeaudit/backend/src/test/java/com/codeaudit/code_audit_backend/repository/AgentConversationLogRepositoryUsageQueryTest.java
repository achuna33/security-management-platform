package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;

import javax.persistence.EntityManager;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-241 部署复测发现：Token 用量按日趋势改为逐行取回、在调用方按本地日分桶。
 * 在 H2 上跑通新的 JPQL（写错要等到应用启动时才暴露），并确认只取窗口内的 assistant 行。
 */
class AgentConversationLogRepositoryUsageQueryTest {

    private static SessionFactory factory;

    private EntityManager em;
    private AgentConversationLogRepository repository;

    @BeforeAll
    static void database() {
        factory = new Configuration().addAnnotatedClass(AgentConversationLogEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url",
                        "jdbc:h2:mem:conv_log_usage;MODE=MySQL;DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
    }

    @AfterAll
    static void closeDatabase() {
        if (factory != null) {
            factory.close();
        }
    }

    @BeforeEach
    void setUp() {
        em = factory.createEntityManager();
        em.getTransaction().begin();
        em.createQuery("delete from AgentConversationLogEntity").executeUpdate();
        em.getTransaction().commit();
        repository = new JpaRepositoryFactory(em).getRepository(AgentConversationLogRepository.class);
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) {
            em.getTransaction().rollback();
        }
        em.close();
    }

    @Test
    void returnsOnlyAssistantRowsInsideTheWindowWithTimeAndTokens() {
        LocalDateTime from = LocalDateTime.parse("2026-11-04T00:00:00");
        LocalDateTime to = LocalDateTime.parse("2026-11-07T00:00:00");
        save("assistant", LocalDateTime.parse("2026-11-04T00:10:00"), 100L, 20L);
        save("assistant", LocalDateTime.parse("2026-11-06T03:00:00"), 50L, 5L);
        save("assistant", LocalDateTime.parse("2026-11-06T23:59:59"), 30L, 3L);
        save("user", LocalDateTime.parse("2026-11-05T12:00:00"), 999L, 999L);
        save("assistant", LocalDateTime.parse("2026-11-07T00:00:00"), 999L, 999L);
        save("assistant", LocalDateTime.parse("2026-11-03T23:59:59"), 999L, 999L);

        List<Object[]> rows = repository.listAssistantUsage(from, to);

        assertEquals(3, rows.size());
        Set<String> times = new HashSet<String>();
        long prompt = 0;
        for (Object[] row : rows) {
            Object createdAt = row[0];
            assertTrue(createdAt instanceof java.time.LocalDateTime || createdAt instanceof java.sql.Timestamp,
                    "时间列应可直接换算为本地时间，实际类型 " + (createdAt == null ? "null" : createdAt.getClass().getName()));
            // Hibernate 可能给 LocalDateTime 也可能给 java.sql.Timestamp：统一成固定格式再比较
            //（LocalDateTime.toString() 在秒为 0 时会省略秒，长度不固定）
            LocalDateTime local = createdAt instanceof java.time.LocalDateTime
                    ? (java.time.LocalDateTime) createdAt : ((java.sql.Timestamp) createdAt).toLocalDateTime();
            times.add(local.format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss")));
            prompt += ((Number) row[1]).longValue();
        }
        assertEquals(new HashSet<String>(Arrays.asList(
                "2026-11-04T00:10:00", "2026-11-06T03:00:00", "2026-11-06T23:59:59")), times);
        assertEquals(180L, prompt);
    }

    private void save(String role, LocalDateTime createdAt, Long promptTokens, Long completionTokens) {
        AgentConversationLogEntity entity = new AgentConversationLogEntity();
        entity.setRole(role);
        entity.setTurnNumber(1);
        entity.setContent("x");
        entity.setTruncated(false);
        entity.setCreatedAt(createdAt);
        entity.setPromptTokens(promptTokens);
        entity.setCompletionTokens(completionTokens);
        em.getTransaction().begin();
        repository.save(entity);
        em.getTransaction().commit();
    }
}
