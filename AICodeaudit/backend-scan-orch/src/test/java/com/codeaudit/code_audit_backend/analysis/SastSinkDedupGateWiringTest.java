package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.cpp.CppFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.node.NodeFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.php.PhpFindingPersistenceService;
import com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService;
import com.codeaudit.code_audit_backend.audit.SastScanProperties;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.ConfigurationPropertiesBindingPostProcessor;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;

/**
 * 闸门的 Spring 装配（TODO-249）：各通道的 {@code sinkDedupGate} 是 {@code @Autowired(required = false)}
 * 字段，单测都是手工 setField，没有一条既有测试证明容器真的会注入它。这里不起数据库，只装闸门与各通道。
 */
class SastSinkDedupGateWiringTest {

    @Test
    void containerInjectsTheGateIntoEveryWorkerChannelAndDefaultsToShadow() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.registerBean(SastScanProperties.class);
        context.registerBean(SastSinkDedupGate.class);
        context.registerBean(FindingEvidencePersistenceService.class,
                () -> mock(FindingEvidencePersistenceService.class));
        context.registerBean(ObjectMapper.class, () -> new ObjectMapper());
        context.registerBean(SastRuleService.class, () -> mock(SastRuleService.class));
        context.register(NodeFindingPersistenceService.class, PythonFindingPersistenceService.class,
                CppFindingPersistenceService.class, CsharpFindingPersistenceService.class,
                PhpFindingPersistenceService.class, GoDeepFindingPersistenceService.class,
                JavaDeepFindingPersistenceService.class);
        context.refresh();

        SastSinkDedupGate gate = context.getBean(SastSinkDedupGate.class);
        assertEquals(SastSinkDedupGate.Mode.SHADOW, gate.mode(), "不配置时默认 shadow，不会误开折叠");
        for (Class<?> channel : new Class<?>[]{NodeFindingPersistenceService.class,
                PythonFindingPersistenceService.class, CppFindingPersistenceService.class,
                CsharpFindingPersistenceService.class, PhpFindingPersistenceService.class,
                GoDeepFindingPersistenceService.class, JavaDeepFindingPersistenceService.class}) {
            assertSame(gate, ReflectionTestUtils.getField(context.getBean(channel), "sinkDedupGate"),
                    channel.getSimpleName() + " 应注入容器里的闸门");
        }
        context.close();
    }

    @Test
    void containerInjectsTheGateFromScanSastProperties() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().getSystemProperties().put("scan.sast.sink-dedup-mode", "on");
        try {
            // 裸容器不自动绑定 @ConfigurationProperties：Spring Boot 应用里由它注册这个后处理器
            ConfigurationPropertiesBindingPostProcessor.register(context);
            context.registerBean(SastScanProperties.class);
            context.registerBean(SastSinkDedupGate.class);
            context.refresh();

            assertEquals(SastSinkDedupGate.Mode.ON, context.getBean(SastSinkDedupGate.class).mode());
        } finally {
            context.close();
            System.clearProperty("scan.sast.sink-dedup-mode");
        }
    }

    @Test
    void gateAbsentMeansOffForChannelsConstructedByHand() {
        NodeFindingPersistenceService service = new NodeFindingPersistenceService(
                mock(FindingEvidencePersistenceService.class), new ObjectMapper());

        assertNull(ReflectionTestUtils.getField(service, "sinkDedupGate"), "未装配时字段为 null");
        assertEquals(SastSinkDedupGate.Mode.OFF,
                SastSinkDedupGate.planFindingsIfPresent(null, SastSinkDedupGate.CHANNEL_NODE,
                        java.util.Collections.<UnifiedFinding>emptyList(), finding -> true).mode());
    }
}
