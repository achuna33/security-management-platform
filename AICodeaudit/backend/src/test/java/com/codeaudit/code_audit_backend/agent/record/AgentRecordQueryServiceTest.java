package com.codeaudit.code_audit_backend.agent.record;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.common.error.AppException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;

import javax.persistence.EntityManager;
import java.time.LocalDateTime;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class AgentRecordQueryServiceTest {
    private static SessionFactory factory;
    private EntityManager em;
    private AgentRecordQueryService service;
    private AgentExecutionEventRepository eventRepository;

    @BeforeAll
    static void database() {
        factory = new Configuration().addAnnotatedClass(AnalysisRun.class)
                .addAnnotatedClass(AgentExecutionEvent.class)
                .addAnnotatedClass(AiChatSession.class).addAnnotatedClass(AiChatMessage.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:agent_records;DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
    }

    @AfterAll
    static void closeDatabase() {
        if (factory != null) factory.close();
    }

    @BeforeEach
    void setUp() {
        em = factory.createEntityManager();
        em.getTransaction().begin();
        em.createQuery("delete from AgentExecutionEvent").executeUpdate();
        em.createQuery("delete from AiChatMessage").executeUpdate();
        em.createQuery("delete from AiChatSession").executeUpdate();
        em.createQuery("delete from AnalysisRun").executeUpdate();
        em.getTransaction().commit();
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(em);
        eventRepository = repositories.getRepository(AgentExecutionEventRepository.class);
        service = new AgentRecordQueryService(repositories.getRepository(AnalysisRunRepository.class),
                eventRepository, repositories.getRepository(AiChatSessionRepository.class),
                repositories.getRepository(AiChatMessageRepository.class), new AgentRecordSanitizer(new ObjectMapper()));
    }

    @AfterEach
    void closeEntityManager() {
        if (em.getTransaction().isActive()) em.getTransaction().rollback();
        em.close();
    }

    @Test
    void runListFiltersProjectTaskAndStatusAndIncludesHistoricalAiMemRuns() {
        run("old-ai", 1L, 10L, "AI_MEM", AnalysisRun.RunStatus.FAILED);
        run("cli-ai", 1L, 11L, "AI_MEM+CLI_WORKER", AnalysisRun.RunStatus.COMPLETED);
        run("java", 1L, 10L, "JAVA_DEEP", AnalysisRun.RunStatus.COMPLETED);
        run("other-project", 2L, 10L, "AI_MEM", AnalysisRun.RunStatus.FAILED);

        Map<String, Object> result = service.listRuns(1L, 10L, "failed", 0, 20);

        assertEquals(1L, result.get("totalElements"));
        assertEquals("old-ai", content(result).get(0).get("runId"));
        assertEquals(false, content(result).get(0).get("recordingAvailable"));
        assertEquals(2L, service.listRuns(1L, null, null, 0, 20).get("totalElements"));
    }

    @Test
    void paginationBoundsAndStableOrderAreAppliedInDatabase() {
        run("first", 1L, 10L, "AI_MEM", AnalysisRun.RunStatus.RUNNING);
        run("second", 1L, 10L, "AI_MEM", AnalysisRun.RunStatus.RUNNING);

        Map<String, Object> bounded = service.listRuns(null, null, null, -4, 99999);
        assertEquals(0, bounded.get("currentPage"));
        assertEquals(100, bounded.get("size"));
        assertEquals("second", content(bounded).get(0).get("runId"));
        assertEquals("first", content(service.listRuns(null, null, null, 1, 1)).get(0).get("runId"));
        assertThrows(IllegalArgumentException.class, () -> service.listRuns(null, null, "not-a-status", 0, 20));
    }

    @Test
    void eventsAreIsolatedByExactRunAndProjectAndOrderedForConversationReplay() {
        run("run-a", 1L, 10L, "AI_MEM", AnalysisRun.RunStatus.COMPLETED);
        run("run-b", 1L, 11L, "AI_MEM", AnalysisRun.RunStatus.COMPLETED);
        event("run-a", 1L, "MESSAGE", "{\"content\":\"first\"}", "model-old");
        event("run-a", 1L, "TOOL_RESULT", "{\"output\":\"output\"}", null);
        event("run-a", 1L, "MESSAGE", "{\"content\":\"last\"}", "model-new");
        event("run-a", 999L, "MESSAGE", "{\"content\":\"wrong-project\"}", null);
        event("run-b", 1L, "MESSAGE", "{\"content\":\"wrong-run\"}", null);

        Map<String, Object> result = service.listEvents("run-a", "message", 0, 20);

        assertEquals(2L, result.get("totalElements"));
        assertTrue(content(result).get(0).get("payload").toString().contains("first"));
        assertTrue(content(result).get(1).get("payload").toString().contains("last"));
        assertEquals("model-new", service.getRun("run-a").get("model"));
        assertEquals(true, service.getRun("run-a").get("recordingAvailable"));
    }

    @Test
    void missingAndNonAiRunsAndMissingSessionsReturnNotFound() {
        run("java-only", 1L, 1L, "JAVA_DEEP", AnalysisRun.RunStatus.COMPLETED);
        assertEquals(404, assertThrows(AppException.class, () -> service.getRun("java-only")).getHttpStatus());
        assertEquals(404, assertThrows(AppException.class, () -> service.listEvents("missing", null, 0, 20)).getHttpStatus());
        assertEquals(404, assertThrows(AppException.class, () -> service.getSession(-1L)).getHttpStatus());
        assertEquals(404, assertThrows(AppException.class, () -> service.listMessages(-1L, 0, 20)).getHttpStatus());
    }

    @Test
    void closedSessionsRemainReadableAndMessagesAreScopedAndRedacted() {
        AiChatSession closed = session(1L, "inactive", "defect_audit:23:p:abc");
        AiChatSession other = session(2L, "active", "chat");
        message(closed.getId(), "user", "Authorization: Bearer test-key-one");
        message(closed.getId(), "assistant", "second");
        message(other.getId(), "assistant", "must-not-appear");

        Map<String, Object> list = service.listSessions(1L, "defect_audit", null, 0, 20);

        assertEquals(1L, list.get("totalElements"));
        assertEquals("inactive", content(list).get(0).get("status"));
        assertEquals("DEFECT_REVIEW", content(list).get(0).get("recordType"));
        Map<String, Object> result = service.listMessages(closed.getId(), 0, 1);
        assertEquals(2L, result.get("totalElements"));
        assertEquals("user", content(result).get(0).get("role"));
        assertFalse(result.toString().contains("test-key-one"));
        assertFalse(result.toString().contains("historical-key"));
        assertEquals("second", content(service.listMessages(closed.getId(), 1, 1)).get(0).get("content"));
    }

    @Test
    void legacyEventsAreRedactedAgainOnReadAndMetricsAreAllowlisted() {
        AnalysisRun run = run("sensitive-history", 1L, 1L, "AI_MEM", AnalysisRun.RunStatus.FAILED);
        run.setErrorMessage("failed Authorization: Bearer error-token");
        run.setMetricsJson("{\"elapsedMs\":50,\"apiKey\":\"metrics-token\",\"stageMetrics\":{\"totalTokens\":20,\"endpoint\":\"secret-host\"}}");
        persist(run);
        event("sensitive-history", 1L, "MODEL_RESPONSE", "{\"headers\":{\"Authorization\":\"Bearer stored-token\"},\"content\":\"api_key=content-token\"}", null);

        String view = service.getRun("sensitive-history").toString();
        assertTrue(view.contains("totalTokens=20"));
        assertFalse(view.contains("metrics-token"));
        assertFalse(view.contains("secret-host"));
        assertFalse(view.contains("error-token"));
        String eventView = service.listEvents("sensitive-history", null, 0, 20).toString();
        assertFalse(eventView.contains("stored-token"));
        assertFalse(eventView.contains("content-token"));
    }

    @Test
    void longStructuredPayloadIsPersistedAsValidJsonWithTruncationFlag() throws Exception {
        AgentExecutionEventService recorder = new AgentExecutionEventService(
                new AgentExecutionEventWriter(eventRepository), new AgentRecordSanitizer(new ObjectMapper()));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("content", String.join("", Collections.nCopies(80000, "字")));
        payload.put("apiKey", "never-store-this");
        em.getTransaction().begin();
        recorder.record(AgentExecutionEventRecord.builder().runId("long-run").projectId(1L)
                .eventType("MESSAGE").status("SUCCESS").payload(payload).build());
        em.getTransaction().commit();
        em.clear();
        AgentExecutionEvent event = em.createQuery("from AgentExecutionEvent where runId = 'long-run'", AgentExecutionEvent.class).getSingleResult();

        assertTrue(event.isTruncated());
        assertFalse(event.getPayloadJson().contains("never-store-this"));
        assertEquals(64000, new ObjectMapper().readTree(event.getPayloadJson()).get("content").textValue().length());
    }

    private AnalysisRun run(String id, Long project, Long task, String engine, AnalysisRun.RunStatus status) {
        AnalysisRun run = new AnalysisRun();
        run.setAnalysisRunId(id);
        run.setProjectId(project);
        run.setAuditTaskId(task);
        run.setEngine(engine);
        run.setRequestedEngine(engine);
        run.setStatus(status);
        run.setCreatedAt(LocalDateTime.of(2026, 1, 1, 0, 0));
        persist(run);
        return run;
    }

    private void event(String run, Long project, String type, String json, String model) {
        AgentExecutionEvent event = new AgentExecutionEvent();
        event.setRunId(run);
        event.setProjectId(project);
        event.setEventType(type);
        event.setPayloadJson(json);
        event.setModel(model);
        persist(event);
    }

    private AiChatSession session(Long project, String status, String scene) {
        AiChatSession session = new AiChatSession();
        session.setProjectId(project);
        session.setSystemId(0L);
        session.setUserId("project-" + project);
        session.setProvider("SKILL");
        session.setScene(scene);
        session.setStatus(status);
        session.setCreateTime(new Date());
        session.setUpdateTime(new Date());
        persist(session);
        return session;
    }

    private void message(Long sessionId, String role, String text) {
        AiChatMessage message = new AiChatMessage();
        message.setSessionId(sessionId);
        message.setRole(role);
        message.setContent(text);
        message.setModelSnapshotJson("{\"llmModelAudit\":\"model\",\"apiKey\":\"historical-key\"}");
        message.setMessageTime(new Date(1000));
        message.setCreateTime(new Date());
        persist(message);
    }

    private void persist(Object entity) {
        em.getTransaction().begin();
        em.persist(entity);
        em.getTransaction().commit();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> content(Map<String, Object> page) {
        return (List<Map<String, Object>>) page.get("content");
    }
}
