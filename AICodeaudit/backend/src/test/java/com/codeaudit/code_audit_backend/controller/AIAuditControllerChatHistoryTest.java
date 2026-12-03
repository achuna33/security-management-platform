package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.NativeAgentReadinessService;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.mockito.ArgumentCaptor;

/**
 * 缺陷级 scene（defect_audit:{id}）的对话历史聚合行为：
 * 审计 prompt/response 全部落在链路级会话 defect_audit:{id}:p:{hash}，
 * 聚合视图必须连同子会话一起返回，否则前端只能展示无 rawQuestion 的兜底提问。
 */
@ExtendWith(MockitoExtension.class)
class AIAuditControllerChatHistoryTest {

    @Mock
    private AiChatSessionRepository sessionRepository;
    @Mock
    private AiChatMessageRepository messageRepository;
    @Mock
    private AiChatSessionService chatSessionService;
    @Mock
    private NativeAgentRuntime nativeAgentRuntime;
    @Mock
    private com.codeaudit.code_audit_backend.security.CurrentUserResolver currentUserResolver;

    private AiAuditRuntimeCacheService runtimeCache;
    private AIAuditController controller;

    @BeforeEach
    void setUp() {
        runtimeCache = new AiAuditRuntimeCacheService();
        controller = new AIAuditController(
                currentUserResolver,
                nativeAgentRuntime,
                mock(EnvVariableRepository.class),
                sessionRepository,
                messageRepository,
                chatSessionService,
                mock(ProjectRepository.class),
                mock(HitDefectAuditOrchestrator.class),
                mock(AiAuditBatchJobService.class),
                mock(com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository.class),
                mock(com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository.class),
                mock(NativeAgentReadinessService.class),
                runtimeCache,
                mock(AiAuditLogService.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelRegistry.class),
                mock(VulnerabilityAuditPathService.class),
                mock(VulnerabilityService.class),
                new ObjectMapper(),
                mock(com.codeaudit.code_audit_backend.service.ProjectConfigService.class),
                mock(com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService.class),
                mock(com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService.class));
    }

    @AfterEach
    void tearDown() {
        controller.shutdownExecutors();
    }

    private static AiChatSession session(long id, String scene, String conversationId, long lastMessageAt) {
        AiChatSession s = new AiChatSession();
        s.setId(id);
        s.setUserId("project-7");
        s.setSystemId(0L);
        s.setProjectId(7L);
        s.setScene(scene);
        s.setProvider("dify");
        s.setStatus("active");
        s.setConversationId(conversationId);
        s.setLastMessageAt(new Date(lastMessageAt));
        return s;
    }

    private static AiChatMessage message(long id, long sessionId, String role, String category,
                                         String content, long time) {
        AiChatMessage m = new AiChatMessage();
        m.setId(id);
        m.setSessionId(sessionId);
        m.setRole(role);
        m.setCategory(category);
        m.setContent(content);
        m.setThinking(null);
        m.setMessageTime(new Date(time));
        return m;
    }

    @Test
    void defectLevelSceneIncludesPathOnlySessions() {
        // Go/Java 代码审计的常态：消息只在链路级会话，缺陷级会话不存在
        AiChatSession pathSession = session(11L, "defect_audit:123:p:abcd", "conv-path", 2000L);
        when(sessionRepository.findActiveByProjectAndSceneInclusive(7L, "defect_audit:123"))
                .thenReturn(new ArrayList<>(Collections.singletonList(pathSession)));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(11L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 11L, "user", "prompt", "[漏洞#123] 原始审计 prompt", 1000L),
                        message(2L, 11L, "assistant", "response", "存在漏洞！", 1500L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "defect_audit:123", null, null, null, null, null, null, null);

        Map<String, Object> body = resp.getBody();
        assertEquals("conv-path", body.get("conversationId"));
        assertEquals("defect_audit:123", body.get("scene"));
        List<?> messages = (List<?>) body.get("messages");
        assertEquals(2, messages.size());
        Map<?, ?> promptRow = (Map<?, ?>) messages.get(0);
        assertEquals("user", promptRow.get("role"));
        assertEquals("prompt", promptRow.get("category"));
        assertEquals("[漏洞#123] 原始审计 prompt", promptRow.get("content"));
        verify(sessionRepository, never()).findActiveByProjectAndScene(anyLong(), anyString());
    }

    @Test
    void defectLevelSceneMergesChildSessionsByMessageTime() {
        AiChatSession defectSession = session(10L, "defect_audit:123", "conv-defect", 3000L);
        AiChatSession pathSession = session(11L, "defect_audit:123:p:abcd", "conv-path", 2000L);
        when(sessionRepository.findActiveByProjectAndSceneInclusive(7L, "defect_audit:123"))
                .thenReturn(new ArrayList<>(Arrays.asList(defectSession, pathSession)));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(10L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(3L, 10L, "assistant", "response", "缺陷级回答", 3000L))));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(11L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 11L, "user", "prompt", "链路级 prompt", 1000L),
                        message(2L, 11L, "assistant", "response", "链路级回答", 2000L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "defect_audit:123", null, null, null, null, null, null, null);

        List<?> messages = (List<?>) resp.getBody().get("messages");
        assertEquals(3, messages.size());
        assertEquals("链路级 prompt", ((Map<?, ?>) messages.get(0)).get("content"));
        assertEquals("链路级回答", ((Map<?, ?>) messages.get(1)).get("content"));
        assertEquals("缺陷级回答", ((Map<?, ?>) messages.get(2)).get("content"));
        assertEquals("conv-defect", resp.getBody().get("conversationId"));
    }

    @Test
    void pathLevelSceneStillUsesExactMatch() {
        AiChatSession pathSession = session(11L, "defect_audit:123:p:abcd", "conv-path", 2000L);
        when(sessionRepository.findActiveByProjectAndScene(7L, "defect_audit:123:p:abcd"))
                .thenReturn(new ArrayList<>(Collections.singletonList(pathSession)));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(11L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 11L, "user", "prompt", "链路级 prompt", 1000L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "defect_audit:123:p:abcd", null, null, null, null, null, null, null);

        assertEquals(1, ((List<?>) resp.getBody().get("messages")).size());
        verify(sessionRepository, never())
                .findActiveByProjectAndSceneInclusive(anyLong(), anyString());
    }

    @Test
    void clearDefectLevelSceneDeletesChildSessionsAndEvictsSceneCache() {
        AiChatSession defectSession = session(10L, "defect_audit:123", "conv-defect", 3000L);
        AiChatSession pathSession = session(11L, "defect_audit:123:p:abcd", "conv-path", 2000L);
        when(sessionRepository.findActiveByProjectAndSceneInclusive(7L, "defect_audit:123"))
                .thenReturn(new ArrayList<>(Arrays.asList(defectSession, pathSession)));
        String defectKey = AiAuditRuntimeCacheService.projectConvKey(7L, "defect_audit:123");
        String pathKey = AiAuditRuntimeCacheService.projectConvKey(7L, "defect_audit:123:p:abcd");
        String otherKey = AiAuditRuntimeCacheService.projectConvKey(7L, "defect_audit:999");
        runtimeCache.getConversationIds().put(defectKey,
                new AiAuditRuntimeCacheService.ConvEntry("conv-defect"));
        runtimeCache.getConversationIds().put(pathKey,
                new AiAuditRuntimeCacheService.ConvEntry("conv-path"));
        runtimeCache.getConversationIds().put(otherKey,
                new AiAuditRuntimeCacheService.ConvEntry("conv-other"));

        controller.clearChatHistory(null, null, 7L, "defect_audit:123", null, null, null);

        verify(sessionRepository).deleteById(10L);
        verify(sessionRepository).deleteById(11L);
        assertFalse(runtimeCache.getConversationIds().containsKey(defectKey));
        assertFalse(runtimeCache.getConversationIds().containsKey(pathKey));
        assertTrue(runtimeCache.getConversationIds().containsKey(otherKey));
    }

    @Test
    void defectLevelSceneClassification() {
        assertTrue(AIAuditController.isDefectLevelScene("defect_audit:123"));
        assertFalse(AIAuditController.isDefectLevelScene("defect_audit:123:p:abcd"));
        assertFalse(AIAuditController.isDefectLevelScene("defect_audit"));
        assertFalse(AIAuditController.isDefectLevelScene("audit_chat"));
        assertFalse(AIAuditController.isDefectLevelScene(null));
    }

    @Test
    void auditChatSceneRoutesBySessionIdEvenWhenNotLatest() {
        // 多会话：项目下 sessionId 指向旧会话，历史必须路由到它而非最新 active
        AiChatSession older = session(21L, "audit_chat", "conv-older", 1000L);
        when(sessionRepository.findById(21L)).thenReturn(java.util.Optional.of(older));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(21L))
                .thenReturn(new ArrayList<>(Collections.singletonList(
                        message(1L, 21L, "user", "prompt", "旧会话首条提问", 900L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "audit_chat", null, null, 21L, null, null, null, null);

        Map<String, Object> body = resp.getBody();
        assertEquals("conv-older", body.get("conversationId"));
        assertEquals(21L, body.get("sessionId"));
        List<?> messages = (List<?>) body.get("messages");
        assertEquals(1, messages.size());
        assertEquals("旧会话首条提问", ((Map<?, ?>) messages.get(0)).get("content"));
        // 路由命中时不得再按 project+scene 拉会话列表（避免回落到最新 active）
        verify(sessionRepository, never()).findActiveByProjectAndScene(anyLong(), anyString());
    }

    @Test
    void sessionIdOfForeignProjectIsIgnoredAndFallsBack() {
        // 越权/串项目的 sessionId：忽略路由，回落到该项目最新 active 会话
        AiChatSession foreign = session(99L, "audit_chat", "conv-foreign", 9000L);
        foreign.setProjectId(8L);
        when(sessionRepository.findById(99L)).thenReturn(java.util.Optional.of(foreign));
        AiChatSession mine = session(30L, "audit_chat", "conv-mine", 500L);
        when(sessionRepository.findActiveByProjectAndScene(7L, "audit_chat"))
                .thenReturn(new ArrayList<>(Collections.singletonList(mine)));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(30L))
                .thenReturn(new ArrayList<>(Collections.singletonList(
                        message(2L, 30L, "user", "prompt", "本项目的提问", 400L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "audit_chat", null, null, 99L, null, null, null, null);

        assertEquals(30L, resp.getBody().get("sessionId"));
        assertEquals("本项目的提问",
                ((Map<?, ?>) ((List<?>) resp.getBody().get("messages")).get(0)).get("content"));
    }

    @Test
    void clearWithSessionIdDeletesOnlyThatSessionAndItsMessages() {
        AiChatSession target = session(21L, "audit_chat", "conv-target", 1000L);
        when(sessionRepository.findById(21L)).thenReturn(java.util.Optional.of(target));
        when(chatSessionService.deleteChatSession(21L)).thenReturn(true);

        controller.clearChatHistory(null, null, 7L, "audit_chat", null, null, 21L);

        verify(chatSessionService).deleteChatSession(21L);
        // 不得按场景整批清除
        verify(sessionRepository, never()).findActiveByProjectAndScene(anyLong(), anyString());
        verify(sessionRepository, never()).deleteById(anyLong());
    }

    @Test
    void chatHistoryOwnershipKeyIgnoresClientUserId() {
        // 越权收口回归（2026-10）：会话归属键必须取服务端认证身份——
        // 旧口径按客户端 userId 直查，任意登录用户改参数即可读/删他人会话
        //（prompt 含被审源码、assistant 含审计结论）
        when(currentUserResolver.resolveCurrentUserId()).thenReturn(5L);
        AiChatSession mine = session(30L, "audit_chat", "conv-mine", 500L);
        mine.setUserId("user-5");
        when(sessionRepository.findActiveByScope(
                eq("user-5"), anyLong(), anyLong(), eq("audit_chat")))
                .thenReturn(new ArrayList<>(Collections.singletonList(mine)));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(30L))
                .thenReturn(new ArrayList<>(Collections.singletonList(
                        message(2L, 30L, "user", "prompt", "我的提问", 400L))));

        // 客户端伪造他人 userId——必须被忽略
        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory("victim-user", null, null, "audit_chat", null, null, null, null, null, null, null);

        assertEquals(1, ((List<?>) resp.getBody().get("messages")).size());
        verify(sessionRepository).findActiveByScope(
                eq("user-5"), anyLong(), anyLong(), eq("audit_chat"));
    }

    // ── 消息级技能产物下载（data.export → 完整 CSV）────────────────────────────

    private static final String SKILL_HIT_WITH_EXPORT = "{"
            + "\"skillIds\":[\"dependency-vuln-scan\"],"
            + "\"export\":{\"filename\":\"dep.csv\",\"rows\":3},"
            + "\"exportData\":{\"filename\":\"dep.csv\",\"sections\":["
            + "{\"title\":\"扫描概况\",\"header\":[\"指标\",\"值\"],\"rows\":[[\"依赖总数\",5],[\"漏洞总数\",3]]},"
            + "{\"title\":\"漏洞明细\",\"header\":[\"严重度\",\"依赖\"],\"rows\":[[\"高危,lodash\",\"x\"]]}"
            + "]}}";

    @Test
    void skillExportDownloadStreamsCsvWithBomAndDisposition() {
        // 归属闸(2026-10):消息所属会话归属当前用户——mock 认证身份与会话 userId 匹配
        AiChatSession owned = session(30L, "audit_chat", "conv", 1000L);
        owned.setUserId("user-5");
        when(currentUserResolver.resolveCurrentUserId()).thenReturn(5L);
        when(sessionRepository.findById(30L)).thenReturn(java.util.Optional.of(owned));
        AiChatMessage row = message(55L, 30L, "assistant", "response", "扫描完成", 1000L);
        row.setContextMetadataJson(SKILL_HIT_WITH_EXPORT);
        when(messageRepository.findById(55L)).thenReturn(java.util.Optional.of(row));

        ResponseEntity<byte[]> resp = controller.downloadSkillExport(55L);

        assertEquals(200, resp.getStatusCodeValue());
        byte[] body = resp.getBody();
        assertTrue(body != null && body.length > 0);
        assertEquals(0xEF, body[0] & 0xFF, "应带 UTF-8 BOM");
        assertEquals(0xBB, body[1] & 0xFF);
        assertEquals(0xBF, body[2] & 0xFF);
        String text = new String(body, java.nio.charset.StandardCharsets.UTF_8).substring(1);
        assertTrue(text.contains("扫描概况"));
        assertTrue(text.contains("\"高危,lodash\",x"), "含逗号单元格应加引号转义");
        String disposition = resp.getHeaders().getFirst("Content-Disposition");
        assertTrue(disposition != null && disposition.contains("dep.csv"),
                "应回传清洗后的文件名: " + disposition);
    }

    @Test
    void skillExportDownload404WithoutExportDataOrMessage() {
        // 归属闸(2026-10):会话归属当前用户,否则 403 先于 404
        AiChatSession owned = session(30L, "audit_chat", "conv", 1000L);
        owned.setUserId("user-5");
        when(currentUserResolver.resolveCurrentUserId()).thenReturn(5L);
        when(sessionRepository.findById(30L)).thenReturn(java.util.Optional.of(owned));
        AiChatMessage noExport = message(56L, 30L, "assistant", "response", "普通回复", 1000L);
        noExport.setContextMetadataJson("{\"skillIds\":[\"x\"]}");
        when(messageRepository.findById(56L)).thenReturn(java.util.Optional.of(noExport));
        assertEquals(404, controller.downloadSkillExport(56L).getStatusCodeValue());
    }

    @Test
    void skillExportDownloadForbiddenForForeignSession() {
        // 越权回归(2026-10):他人会话的消息导出必须 403
        AiChatSession foreign = session(31L, "audit_chat", "conv-x", 1000L);
        foreign.setUserId("user-999");
        when(currentUserResolver.resolveCurrentUserId()).thenReturn(5L);
        when(sessionRepository.findById(31L)).thenReturn(java.util.Optional.of(foreign));
        AiChatMessage row = message(57L, 31L, "assistant", "response", "x", 1000L);
        row.setContextMetadataJson(SKILL_HIT_WITH_EXPORT);
        when(messageRepository.findById(57L)).thenReturn(java.util.Optional.of(row));
        assertEquals(403, controller.downloadSkillExport(57L).getStatusCodeValue());
    }

    @Test
    void historyRowsStripExportDataButKeepSummary() {
        AiChatSession mine = session(30L, "audit_chat", "conv-mine", 500L);
        when(sessionRepository.findActiveByProjectAndScene(7L, "audit_chat"))
                .thenReturn(new ArrayList<>(Collections.singletonList(mine)));
        AiChatMessage withExport = message(2L, 30L, "assistant", "response", "扫描完成", 400L);
        withExport.setContextMetadataJson(SKILL_HIT_WITH_EXPORT);
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(30L))
                .thenReturn(new ArrayList<>(Collections.singletonList(withExport)));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, "audit_chat", null, null, null, null, null, null, null);

        Map<?, ?> skillHit = (Map<?, ?>) ((Map<?, ?>) ((List<?>) resp.getBody().get("messages")).get(0)).get("skillHit");
        assertTrue(skillHit != null, "skillHit 摘要应保留");
        assertTrue(!skillHit.containsKey("exportData"), "exportData 全量不应下发历史列表");
        Map<?, ?> export = (Map<?, ?>) skillHit.get("export");
        assertTrue(export != null && "dep.csv".equals(export.get("filename")), "export 摘要应保留");
        assertEquals(3, ((Number) export.get("rows")).intValue());
    }

    // ── 前端内存整改 P1：分页 / view=summary / defectId 过滤（§4.1）──────────────

    private static AiChatMessage messageWithThinking(long id, long sessionId, String content,
                                                     String thinking, String metadataJson, long time) {
        AiChatMessage m = message(id, sessionId, "assistant", "batch_defect", content, time);
        m.setThinking(thinking);
        m.setContextMetadataJson(metadataJson);
        return m;
    }

    @Test
    void paginationReturnsLatestPageInChronologicalOrder() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 40L, "assistant", "batch_event", "m1", 1000L),
                        message(2L, 40L, "assistant", "batch_event", "m2", 2000L),
                        message(3L, 40L, "assistant", "batch_event", "m3", 3000L),
                        message(4L, 40L, "assistant", "batch_event", "m4", 4000L),
                        message(5L, 40L, "assistant", "batch_event", "m5", 5000L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, 0, 2, null, null);

        Map<String, Object> body = resp.getBody();
        assertEquals(5L, ((Number) body.get("total")).longValue());
        assertEquals(Boolean.TRUE, body.get("hasMore"), "还有更早消息");
        List<?> messages = (List<?>) body.get("messages");
        assertEquals(2, messages.size(), "page=0 只取最近一页");
        assertEquals("m4", ((Map<?, ?>) messages.get(0)).get("content"), "页内保持时间正序");
        assertEquals("m5", ((Map<?, ?>) messages.get(1)).get("content"));
    }

    @Test
    void paginationSecondPageAndExhaustion() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 40L, "assistant", "batch_event", "m1", 1000L),
                        message(2L, 40L, "assistant", "batch_event", "m2", 2000L),
                        message(3L, 40L, "assistant", "batch_event", "m3", 3000L))));

        ResponseEntity<Map<String, Object>> page1 =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, 1, 2, null, null);
        assertEquals("m1", ((Map<?, ?>) ((List<?>) page1.getBody().get("messages")).get(0)).get("content"));
        assertEquals(Boolean.FALSE, page1.getBody().get("hasMore"), "翻完最后一页");

        ResponseEntity<Map<String, Object>> page2 =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, 2, 2, null, null);
        assertTrue(((List<?>) page2.getBody().get("messages")).isEmpty(), "越界页返回空");
        assertEquals(Boolean.FALSE, page2.getBody().get("hasMore"));
    }

    @Test
    void summaryViewStripsThinkingAndToolTrace() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        String metadata = "{\"defectId\":123,\"toolTrace\":[{\"seq\":1,\"tool\":\"read_file\",\"status\":\"done\"}]}";
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Collections.singletonList(
                        messageWithThinking(1L, 40L, "✅ 缺陷 #123 审计完成", "思考过程…", metadata, 1000L))));

        ResponseEntity<Map<String, Object>> summary =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, null, null, "summary", null);
        Map<?, ?> summaryRow = (Map<?, ?>) ((List<?>) summary.getBody().get("messages")).get(0);
        assertFalse(summaryRow.containsKey("thinking"), "summary 视图不下发 thinking");
        assertFalse(summaryRow.containsKey("toolTrace"), "summary 视图不下发 toolTrace");
        assertEquals("✅ 缺陷 #123 审计完成", summaryRow.get("content"), "正文保留");
        assertEquals(123L, ((Number) summaryRow.get("defectId")).longValue(), "summary 视图回带轻量 defectId 供按需拉取");

        ResponseEntity<Map<String, Object>> full =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, null, null, "full", null);
        Map<?, ?> fullRow = (Map<?, ?>) ((List<?>) full.getBody().get("messages")).get(0);
        assertEquals("思考过程…", fullRow.get("thinking"), "full 视图行为不变");
        assertTrue(fullRow.containsKey("toolTrace"));
    }

    @Test
    void batchSummaryRowCarriesStructuredSummaryInBothViews() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        AiChatMessage summary = message(9L, 40L, "assistant",
                com.codeaudit.code_audit_backend.audit.ai.BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY,
                "🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2", 5000L);
        summary.setContextMetadataJson("{\"summary\":{\"schema\":\"batch_summary/1\",\"counts\":{\"defectTotal\":2,"
                + "\"confirmed\":1,\"review\":0,\"falsePositive\":1,\"skipped\":0,\"failed\":0,\"unprocessed\":0},"
                + "\"confirmed\":[{\"defectId\":42,\"name\":\"SQL 注入\"}]}}");
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 40L, "assistant", "batch_event", "🚀 批量审计已开始", 1000L),
                        summary)));

        for (String view : new String[] {"summary", "full"}) {
            ResponseEntity<Map<String, Object>> resp =
                    controller.getChatHistory(null, null, 7L, null, null, null, 40L, null, null, view, null);
            List<?> messages = (List<?>) resp.getBody().get("messages");
            Map<?, ?> summaryRow = (Map<?, ?>) messages.get(1);
            assertEquals(com.codeaudit.code_audit_backend.audit.ai.BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY,
                    summaryRow.get("category"));
            assertEquals("🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2", summaryRow.get("content"), "正文照常下发");
            Map<?, ?> structured = (Map<?, ?>) summaryRow.get("summary");
            assertEquals("batch_summary/1", structured.get("schema"), view + " 视图带结构化总结");
            Map<?, ?> counts = (Map<?, ?>) structured.get("counts");
            assertEquals(1, ((Number) counts.get("confirmed")).intValue());
            assertEquals(1, ((List<?>) structured.get("confirmed")).size());
            // 普通事件行不带 summary
            assertFalse(((Map<?, ?>) messages.get(0)).containsKey("summary"));
        }
    }

    @Test
    void batchSummaryRowWithoutMetadataStaysPlainText() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Collections.singletonList(
                        message(9L, 40L, "assistant",
                                com.codeaudit.code_audit_backend.audit.ai.BatchAuditSessionRecorder.CATEGORY_BATCH_SUMMARY,
                                "🏁 批次结束：完成 1 / 跳过 0 / 失败 0 / 总数 1", 5000L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, null, null, "summary", null);

        Map<?, ?> row = (Map<?, ?>) ((List<?>) resp.getBody().get("messages")).get(0);
        assertFalse(row.containsKey("summary"), "元数据缺失/损坏时不伪造 summary，前端退回纯文本行");
        assertEquals("🏁 批次结束：完成 1 / 跳过 0 / 失败 0 / 总数 1", row.get("content"));
    }

    @Test
    void defectIdFilterReturnsOnlyMatchingMessages() {
        AiChatSession mine = session(40L, "batch_audit:159", "conv", 5000L);
        when(sessionRepository.findById(40L)).thenReturn(java.util.Optional.of(mine));
        when(messageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(40L))
                .thenReturn(new ArrayList<>(Arrays.asList(
                        message(1L, 40L, "assistant", "batch_event", "🚀 批量审计已开始", 1000L),
                        messageWithThinking(2L, 40L, "✅ 缺陷 #123 审计完成", "思考A",
                                "{\"defectId\":123,\"conclusion\":\"存在漏洞\"}", 2000L),
                        messageWithThinking(3L, 40L, "✅ 缺陷 #456 审计完成", "思考B",
                                "{\"defectId\":456,\"conclusion\":\"误报\"}", 3000L))));

        ResponseEntity<Map<String, Object>> resp =
                controller.getChatHistory(null, null, 7L, null, null, null, 40L, null, null, "full", 123L);

        List<?> messages = (List<?>) resp.getBody().get("messages");
        assertEquals(1, messages.size(), "只返回 defectId=123 的消息");
        assertEquals("思考A", ((Map<?, ?>) messages.get(0)).get("thinking"));
    }

    @Test
    void chatAgentFailurePersistsErrorAndUpdatesSession() {
        // 线上事故回归：Agent 执行异常时旧实现只推 SSE 不落库——会话永远只剩 1 条用户消息，
        // 前端历史刷新还会把已流出的内容冲掉（用户看到回复凭空消失）
        AiChatSession chatSession = session(31L, "audit_chat", null, System.currentTimeMillis());
        when(chatSessionService.resolveChatSession(any(), anyBoolean(), anyString(), any(), any(),
                eq("audit_chat"), anyString(), any()))
                .thenReturn(chatSession);
        when(nativeAgentRuntime.run(any(), any(), any()))
                .thenThrow(new RuntimeException("模型调用失败"));

        controller.chat("测试消息", "project-7", "req-err-1", null, 7L, 7L, null, true);

        // 用户消息在请求线程同步落库；异常收口在异步线程补落 assistant/error，
        // 且会话被保存（lastMessageAt 更新）
        ArgumentCaptor<AiChatMessage> msgCaptor = ArgumentCaptor.forClass(AiChatMessage.class);
        verify(messageRepository, timeout(8000).atLeast(2)).save(msgCaptor.capture());
        List<AiChatMessage> saved = msgCaptor.getAllValues();
        assertTrue(saved.stream().anyMatch(m -> "user".equals(m.getRole())
                        && "测试消息".equals(m.getContent())),
                "用户消息应先落库");
        assertTrue(saved.stream().anyMatch(m -> "assistant".equals(m.getRole())
                        && "error".equals(m.getCategory())
                        && m.getContent() != null && !m.getContent().trim().isEmpty()),
                "Agent 异常必须落库 assistant/error 消息，实际落库: " + saved);
        verify(sessionRepository, timeout(8000).atLeastOnce()).save(any(AiChatSession.class));
    }
}
