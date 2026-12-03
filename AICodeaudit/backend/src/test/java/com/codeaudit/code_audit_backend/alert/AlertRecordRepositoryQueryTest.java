package com.codeaudit.code_audit_backend.alert;

import com.codeaudit.code_audit_backend.alert.rule.CodeStoreImportFailedRule;
import com.codeaudit.code_audit_backend.alert.rule.EngineOfflineRule;
import com.codeaudit.code_audit_backend.alert.rule.EngineQueueDepthRule;
import com.codeaudit.code_audit_backend.alert.rule.FallbackRateRule;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;

import javax.persistence.EntityManager;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

/**
 * TODO-241（运维验收 OPS-03）：在 H2 上校验告警仓储新增的两条派生查询（启动时 Spring Data 会校验方法名，
 * 这里提前暴露拼写或属性名错误），并端到端验证「一次性信号过期」只处理对应规则、只处理超时的记录。
 */
class AlertRecordRepositoryQueryTest {

    private static final Instant NOW = Instant.parse("2026-12-03T03:00:00Z");

    private static SessionFactory factory;
    private EntityManager em;
    private AlertRecordRepository repository;
    private AlertProperties properties;
    private AlertScheduler scheduler;

    @BeforeAll
    static void database() {
        factory = new Configuration().addAnnotatedClass(AlertRecord.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:alert_records;DB_CLOSE_DELAY=-1")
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
        em.createQuery("delete from AlertRecord").executeUpdate();
        em.getTransaction().commit();
        repository = new JpaRepositoryFactory(em).getRepository(AlertRecordRepository.class);
        properties = new AlertProperties();
        scheduler = new AlertScheduler(properties, mock(AlertStateMachine.class), mock(FallbackRateRule.class),
                mock(EngineQueueDepthRule.class), mock(EngineOfflineRule.class), mock(CodeStoreImportFailedRule.class),
                repository, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) {
            em.getTransaction().rollback();
        }
        em.close();
    }

    @Test
    void oneShotSignalsExpireAfterTheTtlWhileOtherRulesAndFreshSignalsStayFiring() {
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(3 * 3600));
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(125 * 60));
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(30 * 60));
        save(AlertRecord.RULE_ENGINE_OFFLINE, AlertRecord.STATUS_FIRING, NOW.minusSeconds(10 * 24 * 3600L));
        save(AlertRecord.RULE_ENGINE_OFFLINE, AlertRecord.STATUS_RESOLVED, NOW.minusSeconds(5 * 24 * 3600L));

        em.getTransaction().begin();
        scheduler.expireOneShotSignals();
        em.getTransaction().commit();

        List<AlertRecord> stillFiring = repository.findByStatusOrderByFirstTriggeredAtDesc(AlertRecord.STATUS_FIRING);
        assertEquals(2, stillFiring.size(), "刚触发的一次性信号与引擎离线告警都不应被过期");
        assertEquals(3, repository.countByStatus(AlertRecord.STATUS_RESOLVED));
        for (AlertRecord record : repository.findByRuleKeyAndStatusAndFirstTriggeredAtBefore(
                AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_RESOLVED, NOW)) {
            assertEquals(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, record.getRuleKey());
        }
    }

    @Test
    void derivedQueriesOnlyMatchTheRequestedRuleStatusAndCutoff() {
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(3600));
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(60));
        save(AlertRecord.RULE_ENGINE_OFFLINE, AlertRecord.STATUS_FIRING, NOW.minusSeconds(3600));

        List<AlertRecord> matched = repository.findByRuleKeyAndStatusAndFirstTriggeredAtBefore(
                AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(120 * 60));
        assertEquals(0, matched.size(), "默认 TTL 120 分钟：一小时前触发的还没过期");

        List<AlertRecord> earlier = repository.findByRuleKeyAndStatusAndFirstTriggeredAtBefore(
                AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(30 * 60));
        assertEquals(1, earlier.size());
        assertEquals(3, repository.countByStatus(AlertRecord.STATUS_FIRING));
    }

    @Test
    void expiringCanBeSwitchedOff() {
        properties.setOneShotTtlMinutes(0);
        save(AlertRecord.RULE_SUPPLY_GAP_FILE_PRESENT, AlertRecord.STATUS_FIRING, NOW.minusSeconds(48 * 3600L));

        em.getTransaction().begin();
        scheduler.expireOneShotSignals();
        em.getTransaction().commit();

        assertEquals(1, repository.countByStatus(AlertRecord.STATUS_FIRING));
    }

    private AlertRecord save(String ruleKey, String status, Instant firstTriggeredAt) {
        AlertRecord record = new AlertRecord();
        record.setRuleKey(ruleKey);
        record.setDedupKey(ruleKey + ":" + firstTriggeredAt.toEpochMilli());
        record.setSeverity(AlertRecord.SEVERITY_WARNING);
        record.setStatus(status);
        record.setFirstTriggeredAt(firstTriggeredAt);
        record.setResolvedAt(AlertRecord.STATUS_RESOLVED.equals(status) ? firstTriggeredAt.plusSeconds(60) : null);
        em.getTransaction().begin();
        AlertRecord saved = repository.save(record);
        em.getTransaction().commit();
        return saved;
    }
}
