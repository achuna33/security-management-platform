package com.codeaudit.code_audit_backend.controller;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.NativeAgentReadinessService;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.security.CurrentUserResolver;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.util.ReflectionUtils;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

/**
 * GET /hit-defects?jobId= 的批次进度订阅走专用线程池：订阅在批次结束前一直占着线程，
 * 此前与单条重审共用 defectAuditExecutor（核心 2 线程），两条订阅就能把单条重审堵在队列里
 * （2026-12-17 项目 64：#162698 的重审排了 12 分 19 秒，直到批次结束才启动）。
 */
class AIAuditControllerJobSubscribeExecutorTest {

    private static final String SUBSCRIBE_THREAD_PREFIX = "hit-defects-subscribe-";

    private AiAuditBatchJobService aiAuditBatchJobService;
    private AIAuditController controller;
    private final Set<String> subscriberThreads = ConcurrentHashMap.newKeySet();
    private volatile CountDownLatch release = new CountDownLatch(1);

    @BeforeEach
    void setUp() {
        aiAuditBatchJobService = mock(AiAuditBatchJobService.class);
        controller = new AIAuditController(
                mock(CurrentUserResolver.class),
                mock(NativeAgentRuntime.class),
                mock(EnvVariableRepository.class),
                mock(AiChatSessionRepository.class),
                mock(AiChatMessageRepository.class),
                mock(AiChatSessionService.class),
                mock(ProjectRepository.class),
                mock(HitDefectAuditOrchestrator.class),
                aiAuditBatchJobService,
                mock(AiAuditBatchJobRepository.class),
                mock(EntryPatrolJobRepository.class),
                mock(NativeAgentReadinessService.class),
                new AiAuditRuntimeCacheService(),
                mock(AiAuditLogService.class),
                mock(ChatSkillPromptEnricher.class),
                mock(ChatSkillScanIngestService.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelRegistry.class),
                mock(VulnerabilityAuditPathService.class),
                mock(VulnerabilityService.class),
                new ObjectMapper(),
                mock(ProjectConfigService.class),
                mock(ProjectScanModeService.class),
                mock(AiModelRegistryCompatService.class),
                mock(LocalRagIndexService.class));
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        controller.shutdownExecutors();
    }

    /** 发起一条订阅（jobId 路径）：真实入参走到 runHitDefectsJobSubscribe，返回这条连接的 emitter。 */
    private SseEmitter subscribe(long jobId) {
        return controller.getHitDefects(64L, null, 232L, null, null, null, null, null, null, null,
                true, false, null, jobId, null, null, null,
                new MockHttpServletRequest(), new MockHttpServletResponse());
    }

    /** 桩：订阅线程记下线程名、报到，然后像批次进行中那样一直等着。 */
    private CountDownLatch blockSubscribers(int expected) throws Exception {
        CountDownLatch started = new CountDownLatch(expected);
        doAnswer(inv -> {
            subscriberThreads.add(Thread.currentThread().getName());
            started.countDown();
            release.await();
            return null;
        }).when(aiAuditBatchJobService).subscribeProgress(anyLong(), any(SseEmitter.class), any(AtomicBoolean.class));
        return started;
    }

    private ExecutorService executor(String fieldName) {
        java.lang.reflect.Field field = ReflectionUtils.findField(AIAuditController.class, fieldName);
        assertTrue(field != null, "AIAuditController." + fieldName + " 不存在");
        ReflectionUtils.makeAccessible(field);
        return (ExecutorService) ReflectionUtils.getField(field, controller);
    }

    @Test
    void 两条订阅挂着时_单条重审的线程池仍然空闲_订阅线程有独立名字() throws Exception {
        CountDownLatch started = blockSubscribers(2);

        subscribe(249L);
        subscribe(250L);
        assertTrue(started.await(5, TimeUnit.SECONDS), "两条订阅应在专用线程上启动");

        assertEquals(2, subscriberThreads.size());
        assertTrue(subscriberThreads.stream().allMatch(name -> name.startsWith(SUBSCRIBE_THREAD_PREFIX)),
                subscriberThreads.toString());

        // 缺陷审计线程池不再被订阅占着：往里投一个探针，应当立刻被执行，且不是订阅线程
        ExecutorService auditExecutor = executor("defectAuditExecutor");
        Future<String> probe = auditExecutor.submit(() -> Thread.currentThread().getName());
        String auditThread = probe.get(3, TimeUnit.SECONDS);
        assertFalse(auditThread.startsWith(SUBSCRIBE_THREAD_PREFIX), auditThread);
    }

    @Test
    void 订阅超过上限时_新订阅直接回繁忙并收口_而不是排队占用审计线程() throws Exception {
        CountDownLatch started = blockSubscribers(AIAuditController.JOB_SUBSCRIBE_MAX_THREADS);
        for (long jobId = 1; jobId <= AIAuditController.JOB_SUBSCRIBE_MAX_THREADS; jobId++) {
            subscribe(jobId);
        }
        assertTrue(started.await(10, TimeUnit.SECONDS), "前 32 条订阅都应占着线程");
        assertEquals(AIAuditController.JOB_SUBSCRIBE_MAX_THREADS, subscriberThreads.size());

        SseEmitter rejected = subscribe(999L);

        // 被拒绝的连接：写了一个事件就收口；前 32 条都还连着
        assertTrue(emitterFlag(rejected, "complete"), "超限的订阅应立即 complete");
        assertTrue(sentEventNamed(rejected, "event:error"), "超限的订阅应收到一条 error 事件（繁忙提示）");
        Thread.sleep(200);
        assertEquals(AIAuditController.JOB_SUBSCRIBE_MAX_THREADS, subscriberThreads.size(), "超限的订阅不应被执行");
    }

    @Test
    void 客户端断开导致的写失败不记ERROR_其它异常仍记ERROR() throws Exception {
        Logger log = (Logger) LoggerFactory.getLogger(AIAuditController.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        log.addAppender(appender);
        try {
            CountDownLatch ran = new CountDownLatch(2);
            doAnswer(inv -> {
                ran.countDown();
                throw inv.getArgument(0).equals(1L)
                        ? new java.io.IOException("Broken pipe")
                        : new IllegalStateException("job not found: 2");
            }).when(aiAuditBatchJobService).subscribeProgress(anyLong(), any(SseEmitter.class), any(AtomicBoolean.class));

            subscribe(1L);
            subscribe(2L);
            assertTrue(ran.await(5, TimeUnit.SECONDS));
            Thread.sleep(300);
        } finally {
            log.detachAppender(appender);
            appender.stop();
        }

        List<String> errors = appender.list.stream()
                .filter(e -> e.getLevel().isGreaterOrEqual(ch.qos.logback.classic.Level.ERROR))
                .map(ILoggingEvent::getFormattedMessage).collect(Collectors.toList());
        // INFO 里还有接口入口那两行「hit-defects projectId=…」，只看订阅收尾的
        List<String> infos = appender.list.stream()
                .filter(e -> e.getLevel() == ch.qos.logback.classic.Level.INFO)
                .map(ILoggingEvent::getFormattedMessage)
                .filter(message -> message.startsWith("job subscribe"))
                .collect(Collectors.toList());

        assertEquals(1, errors.size(), errors.toString());
        assertTrue(errors.get(0).contains("job subscribe failed jobId=2"), errors.get(0));
        assertEquals(1, infos.size(), infos.toString());
        assertTrue(infos.get(0).contains("job subscribe closed jobId=1") && infos.get(0).contains("Broken pipe"), infos.get(0));
    }

    /** 连接尚未交给容器时，SseEmitter 把要发的事件（事件名行 / 数据 / 结尾空行各一项）先攒在 earlySendAttempts 里；complete() 只置标志位。 */
    private static boolean sentEventNamed(SseEmitter emitter, String eventNameLine) {
        for (Object attempt : (Set<?>) member(emitter, "earlySendAttempts")) {
            if (String.valueOf(member(attempt, "data")).contains(eventNameLine)) {
                return true;
            }
        }
        return false;
    }

    private static boolean emitterFlag(SseEmitter emitter, String fieldName) {
        return (Boolean) member(emitter, fieldName);
    }

    private static Object member(Object target, String fieldName) {
        java.lang.reflect.Field field = ReflectionUtils.findField(target.getClass(), fieldName);
        assertTrue(field != null, target.getClass().getSimpleName() + "." + fieldName + " 不存在（Spring 版本变了？）");
        ReflectionUtils.makeAccessible(field);
        try {
            return field.get(target);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }
}
