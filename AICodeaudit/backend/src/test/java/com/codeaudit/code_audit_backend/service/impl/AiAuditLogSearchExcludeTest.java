package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;

import javax.persistence.EntityManager;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * TODO-241（运维验收 OPS-26）：AI 日志检索的「排除事件类型」。
 * 日志页默认排除高频的设置面板访问埋点，真实模型调用不再被淹没；显式指定事件类型时以指定为准。
 */
class AiAuditLogSearchExcludeTest {

    private static SessionFactory factory;
    private EntityManager em;
    private AiAuditLogServiceImpl service;

    @BeforeAll
    static void database() {
        factory = new Configuration().addAnnotatedClass(AiAuditLogEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:ai_audit_logs;DB_CLOSE_DELAY=-1")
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
        em.createQuery("delete from AiAuditLogEntity").executeUpdate();
        em.getTransaction().commit();
        AiAuditLogRepository repository = new JpaRepositoryFactory(em).getRepository(AiAuditLogRepository.class);
        service = new AiAuditLogServiceImpl(repository, new AiAuditLogWriter(repository));
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) {
            em.getTransaction().rollback();
        }
        em.close();
    }

    @Test
    void defaultExclusionHidesUsageEventsWhileExplicitEventTypeStillWins() {
        save("SETTINGS_PANEL_VIEW");
        save("SETTINGS_PANEL_VIEW");
        save("SETTINGS_PANEL_VIEW");
        save("PI_AGENT_TURN");
        PageRequest page = PageRequest.of(0, 20);

        Page<AiAuditLogDTO> defaultView = service.search(null, null, null, null, null, null, null, null, null,
                "SETTINGS_PANEL_VIEW", page);
        assertEquals(1, defaultView.getTotalElements());
        assertEquals("PI_AGENT_TURN", defaultView.getContent().get(0).getEventType());

        Page<AiAuditLogDTO> everything = service.search(null, null, null, null, null, null, null, null, null, page);
        assertEquals(4, everything.getTotalElements(), "不带排除条件的旧签名应返回全部");

        Page<AiAuditLogDTO> explicit = service.search("SETTINGS_PANEL_VIEW", null, null, null, null, null, null, null,
                null, "SETTINGS_PANEL_VIEW", page);
        assertEquals(3, explicit.getTotalElements(), "显式指定事件类型时不应用默认排除");
    }

    private void save(String eventType) {
        AiAuditLogEntity entity = new AiAuditLogEntity();
        entity.setEventType(eventType);
        entity.setStatus("SUCCESS");
        em.getTransaction().begin();
        em.persist(entity);
        em.getTransaction().commit();
    }
}
