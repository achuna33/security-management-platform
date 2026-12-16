package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * W3/TODO-168 跨 run 断点续跑的纯判定：只救「再来一次有可能成功」的失败；
 * 留痕整形不得留下悬空工具调用组（OpenAI 兼容协议会报 400）。
 */
class AuditRunResumeTest {

    private static NativeAgentOutcome failed(String code, String error) {
        return NativeAgentOutcome.failed(error, code);
    }

    // ── 可续判定矩阵 ──

    @Test
    void Provider致命错误可续() {
        assertTrue(AuditRunResume.isResumable(failed(null, "HTTP 502 Bad Gateway: upstream connect error")));
        assertTrue(AuditRunResume.isResumable(failed("PROVIDER_ERROR", "HTTP 503 Service Unavailable")));
        // 超时无产出：单轮帽被慢响应吃掉，再来一次可能成功
        assertTrue(AuditRunResume.isResumable(failed(AgentFailureClassifier.CODE_TIMEOUT, "模型响应超时")));
    }

    @Test
    void 空响应与未知致命错误可续() {
        assertTrue(AuditRunResume.isResumable(failed(AgentFailureClassifier.CODE_EMPTY_RESPONSE, "模型未返回响应")));
        // 分类矩阵词法未覆盖的Provider 错误（如网关半截响应）——再来一次可能就好
        assertTrue(AuditRunResume.isResumable(failed(null, "Unexpected end of file from server")));
    }

    @Test
    void 鉴权计费模型不存在参数非法类确定性失败_不续() {
        assertFalse(AuditRunResume.isResumable(failed(null, "HTTP 401 Unauthorized: invalid api key")));
        assertFalse(AuditRunResume.isResumable(failed(null, "HTTP 403 Forbidden")));
        assertFalse(AuditRunResume.isResumable(failed(null, "HTTP 404 Not Found")));
        assertFalse(AuditRunResume.isResumable(failed(null, "insufficient_quota: exceeded your current quota")));
        // 域名解析不了：端点配置问题，重试无济于事
        assertFalse(AuditRunResume.isResumable(failed(null, "java.net.UnknownHostException: api.example.invalid")));
        assertFalse(AuditRunResume.isResumable(failed(null, "UnknownHostException: api.example.invalid")));
        // 分类矩阵词法未覆盖、但文本已明确是确定性失败——同样不续
        assertFalse(AuditRunResume.isResumable(failed(null, "The model `gpt-unknown` does not exist")));
        assertFalse(AuditRunResume.isResumable(failed(null, "InvalidParameter: 参数不合法")));
        assertFalse(AuditRunResume.isResumable(failed(null, "not_found_error: model: foo")));
        assertFalse(AuditRunResume.isResumable(failed(null, "供应商返回：请求的模型不存在，请检查模型名称")));
        assertFalse(AuditRunResume.isResumable(failed(null, "API Key 认证失败，请检查凭证")));
    }

    @Test
    void 限流瞬态类_不续() {
        // 限流与瞬态流错误由 SkillEngineInvoker 的退避档（批量档 3 次）先行重试；
        // 到达内核说明已重试过，续跑只会再撞一次——限流另有批末补审轮处置
        assertFalse(AuditRunResume.isResumable(failed(null, "HTTP 429 Too Many Requests: rate limit exceeded")));
        assertFalse(AuditRunResume.isResumable(failed(null, "Connection broken: IncompleteRead")));
        assertFalse(AuditRunResume.isResumable(failed(null, "java.net.SocketException: Connection reset by peer")));
    }

    @Test
    void 墙钟超时_上下文溢出_超时半截答案_不续() {
        assertFalse(AuditRunResume.isResumable(
                failed(AgentGraphRunner.RUN_WALL_CLOCK_CODE, "整 run 墙钟预算耗尽")));
        assertFalse(AuditRunResume.isResumable(
                failed(ContextGovernor.CONTEXT_OVERFLOW_CODE, "上下文压缩后仍超过窗口预算")));
        assertFalse(AuditRunResume.isResumable(
                failed(AgentFailureClassifier.WIRE_CONTEXT_TOO_LONG, "context_length_exceeded")));
        // 超时半截答案已由 TIMEOUT_PARTIAL 通道落「需要人工复核」
        assertFalse(AuditRunResume.isResumable(
                failed(AgentFailureClassifier.CODE_TIMEOUT_PARTIAL, "模型响应超时")));
    }

    @Test
    void 配置类失败_不续() {
        assertFalse(AuditRunResume.isResumable(failed("ENGINE_NOT_CONFIGURED", "技能引擎调用器未装配")));
        assertFalse(AuditRunResume.isResumable(failed("BAD_REQUEST", "prompt 为空")));
    }

    @Test
    void 成功_空outcome_就地恢复已用_不续() {
        NativeAgentOutcome success = new NativeAgentOutcome();
        success.setFullAnswer("{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}");
        assertFalse(AuditRunResume.isResumable(success));
        assertFalse(AuditRunResume.isResumable(null));

        NativeAgentOutcome recovered = failed(null, "HTTP 502 Bad Gateway");
        recovered.setRecoveryAttempts(1);
        assertFalse(AuditRunResume.isResumable(recovered), "整 run 至多恢复一次：就地恢复已用则不再续跑");
    }

    // ── 留痕整形 ──

    private static AuditLlmMessage assistantWithCalls(String... ids) {
        AuditLlmToolCall[] calls = new AuditLlmToolCall[ids.length];
        for (int i = 0; i < ids.length; i++) {
            calls[i] = new AuditLlmToolCall(ids[i], "supplement_methods", "{}");
        }
        return AuditLlmMessage.assistantTools("", Arrays.asList(calls));
    }

    private static AuditLlmMessage tool(String id) {
        AuditLlmMessage message = AuditLlmMessage.tool(id, "code");
        message.setName("supplement_methods");
        return message;
    }

    private static void assertRoles(List<AuditLlmMessage> messages, String... roles) {
        assertEquals(roles.length, messages.size());
        for (int i = 0; i < roles.length; i++) {
            assertEquals(roles[i], messages.get(i).getRole());
        }
    }

    @Test
    void 工具组完整闭合的留痕_原样保留() {
        List<AuditLlmMessage> trace = Arrays.asList(
                AuditLlmMessage.user("prompt"),
                assistantWithCalls("c1", "c2"), tool("c1"), tool("c2"),
                assistantWithCalls("c3"), tool("c3"));

        List<AuditLlmMessage> closed = AuditRunResume.closeDanglingToolGroups(trace);

        assertRoles(closed, "user", "assistant", "tool", "tool", "assistant", "tool");
        assertEquals(6, trace.size(), "入参不被修改");
    }

    @Test
    void 末尾工具调用组缺回执_从其assistant起截断() {
        List<AuditLlmMessage> trace = Arrays.asList(
                AuditLlmMessage.user("prompt"),
                assistantWithCalls("c1"), tool("c1"),
                assistantWithCalls("c2", "c3"), tool("c2"));

        assertRoles(AuditRunResume.closeDanglingToolGroups(trace), "user", "assistant", "tool");
    }

    @Test
    void 工具组被assistant打断_整组丢弃_其后消息保留() {
        List<AuditLlmMessage> trace = Arrays.asList(
                AuditLlmMessage.user("prompt"),
                assistantWithCalls("c1"),
                AuditLlmMessage.assistant("{\"is_vulnerable\":\"还不确定\"}"),
                AuditLlmMessage.user("上一轮模型调用失败"));

        // 缺回执的 assistant(c1) 移除；后面的 assistant/user 是完整消息，照常保留
        assertRoles(AuditRunResume.closeDanglingToolGroups(trace), "user", "assistant", "user");
    }

    @Test
    void 工具组被user打断_整组丢弃_其后的完整工具组保留() {
        List<AuditLlmMessage> trace = Arrays.asList(
                AuditLlmMessage.user("prompt"),
                assistantWithCalls("c1", "c2"), tool("c1"), // c2 缺回执
                AuditLlmMessage.user("上一轮模型调用失败"),
                assistantWithCalls("c3"), tool("c3"));

        List<AuditLlmMessage> closed = AuditRunResume.closeDanglingToolGroups(trace);
        assertRoles(closed, "user", "user", "assistant", "tool");
        assertEquals("c3", closed.get(3).getToolCallId());
        assertEquals("上一轮模型调用失败", closed.get(1).getContent());
    }

    @Test
    void 孤儿tool回执_丢弃() {
        List<AuditLlmMessage> trace = Arrays.asList(
                AuditLlmMessage.user("prompt"), tool("orphan"),
                assistantWithCalls("c1"), tool("c1"));

        List<AuditLlmMessage> closed = AuditRunResume.closeDanglingToolGroups(trace);
        assertRoles(closed, "user", "assistant", "tool");
        assertEquals("c1", closed.get(2).getToolCallId());
    }

    @Test
    void 留痕只有开场和未闭合工具组_只剩开场() {
        List<AuditLlmMessage> trace = Arrays.asList(AuditLlmMessage.user("prompt"), assistantWithCalls("c1"));

        assertRoles(AuditRunResume.closeDanglingToolGroups(trace), "user");
        assertTrue(AuditRunResume.closeDanglingToolGroups(null).isEmpty());
    }

    @Test
    void 是否已有模型产出() {
        assertFalse(AuditRunResume.hasModelOutput(null));
        assertFalse(AuditRunResume.hasModelOutput(Collections.<AuditLlmMessage>emptyList()));
        // 首次模型调用即失败：留痕里只有 prompt
        assertFalse(AuditRunResume.hasModelOutput(
                Collections.singletonList(AuditLlmMessage.user("prompt"))));
        assertTrue(AuditRunResume.hasModelOutput(Arrays.asList(
                AuditLlmMessage.user("prompt"), AuditLlmMessage.assistant(""))));
    }

    @Test
    void 续跑种子等于基础种子拼接留痕() {
        List<AuditLlmMessage> base = Collections.singletonList(AuditLlmMessage.user("首轮载体"));
        List<AuditLlmMessage> trace = Arrays.asList(AuditLlmMessage.user("prompt"), tool("c1"));

        List<AuditLlmMessage> seeds = AuditRunResume.buildSeeds(base, trace);
        assertRoles(seeds, "user", "user", "tool");
        assertEquals("首轮载体", seeds.get(0).getContent());

        assertEquals(2, AuditRunResume.buildSeeds(null, trace).size());
        assertEquals(1, AuditRunResume.buildSeeds(base, null).size());
        assertTrue(AuditRunResume.buildSeeds(null, null).isEmpty());
    }
}
