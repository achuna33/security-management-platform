package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolAdapter;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AVUL-SAST-00015174 契约整改回归：supplement_methods 三源解析 + 空响应契约
 * （任何分支禁止返回空白）+ 参数 schema 声明面。
 */
class SupplementMethodsToolContractTest {

    private static final String PARSED_WITH_METHODS = "{\"is_vulnerable\":\"还不确定～\","
            + "\"status\":\"processing\",\"need_more_information\":true,"
            + "\"requested_methods\":[\"com.example.vuln.service.FileUploadService"
            + ".validateFile(Lorg/springframework/web/multipart/MultipartFile;)V\"]}";

    private static SupplementMethodsTool tool() {
        // 空依赖服务实例：仅服务解析路径会触碰它，上下文/缺口/引导/chunkResolver 路径不依赖
        return new SupplementMethodsTool(new SupplementMethodService(null, null));
    }

    private static NativeAgentAuditContext context() {
        return new NativeAgentAuditContext();
    }

    @Test
    void 服务缺席_返回TOOL_ERROR不静默() {
        String out = tool().execute(new HashMap<String, Object>());
        assertNotNull(out);
        assertTrue(out.startsWith("TOOL_ERROR"), "应返回 TOOL_ERROR，实际: " + out);
    }

    @Test
    void 上下文未注入_返回TOOL_ERROR不静默() {
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("methods", Arrays.asList("com.foo.Bar"));
        String out = tool().execute(args);
        assertEquals(SupplementMethodsTool.TOOL_ERROR_NO_CONTEXT, out);
        // 伪造 context（非运行时注入的对象）同样拒绝
        Map<String, Object> forged = new HashMap<String, Object>();
        forged.put("context", "FORGED");
        assertEquals(SupplementMethodsTool.TOOL_ERROR_NO_CONTEXT, tool().execute(forged));
    }

    @Test
    void 裸调无方法无缺口_返回引导文案() {
        NativeAgentAuditContext ctx = context();
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        String out = tool().execute(args);
        assertEquals(SupplementMethodsTool.TOOL_EMPTY_METHODS_GUIDANCE, out);
        assertFalse(out.trim().isEmpty());
    }

    @Test
    void 裸调有引擎缺口清单_返回候选引导() {
        NativeAgentAuditContext ctx = context();
        CallChainAuditContext callChain = CallChainAuditContext.builder()
                .unresolvedRelatedMethods(Arrays.asList(
                        "com.example.vuln.service.FileUploadService.validateFile",
                        "com.example.vuln.service.FileUploadService.getFileExtension"))
                .build();
        ctx.setCallChain(callChain);
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        String out = tool().execute(args);
        assertTrue(out.contains("supplement_methods"));
        assertTrue(out.contains("validateFile"), "应包含引擎缺口候选: " + out);
        assertTrue(out.contains("getFileExtension"));
    }

    @Test
    void 会话解析方法点名_chunkResolver路径原样返回() {
        NativeAgentAuditContext ctx = context();
        final List<AiAuditAnswerParser.ParsedAiAnswer> seen = new ArrayList<>();
        ctx.setChunkResolver((parsed, signatures) -> {
            seen.add(parsed);
            return "## 按需补充代码\ncom.foo.Bar.baz 的实现";
        });
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        args.put("parsed", AiAuditAnswerParser.parse(PARSED_WITH_METHODS));
        String out = tool().execute(args);
        assertEquals("## 按需补充代码\ncom.foo.Bar.baz 的实现", out);
        assertEquals(1, seen.size());
        assertFalse(seen.get(0).requestedMethods.isEmpty());
    }

    @Test
    void 模型显式传参_服务未装配或无内容_仍不返回空白() {
        // methods 走统一补码服务路径；服务为 null 已由首测覆盖，此处验证服务返回空时兜底文案
        SupplementMethodsTool realServiceTool = new SupplementMethodsTool(new SupplementMethodService(null, null));
        NativeAgentAuditContext ctx = context();
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        args.put("methods", Arrays.asList("com.example.vuln.service.FileUploadService"));
        String out = realServiceTool.execute(args);
        assertNotNull(out);
        assertFalse(out.trim().isEmpty(), "空响应契约：任何分支不得返回空白");
    }

    @Test
    void 参数归一_List字符串与逗号分隔() {
        assertEquals(Arrays.asList("a.B.c", "d.E.f"),
                SupplementMethodsTool.extractArgMethods(Arrays.asList("a.B.c", " d.E.f ", "a.B.c")));
        assertEquals(Arrays.asList("a.B.c", "d.E.f"),
                SupplementMethodsTool.extractArgMethods("a.B.c,\nd.E.f"));
        assertTrue(SupplementMethodsTool.extractArgMethods(null).isEmpty());
        assertTrue(SupplementMethodsTool.extractArgMethods("  ").isEmpty());
    }

    @Test
    void 参数schema_声明methods数组且适配器转发() {
        JSONObject schema = tool().parametersSchema();
        assertNotNull(schema);
        JSONObject methods = schema.getJSONObject("properties").getJSONObject("methods");
        assertNotNull(methods);
        assertEquals("array", methods.getString("type"));
        assertEquals(8, methods.getIntValue("maxItems"));

        // 双宿主转发：AgentTool → AgentToolbox.Tool 不得再降级为空 schema
        AgentToolbox.Tool adapted = AgentToolAdapter.fromAgentTool(tool());
        JSONObject forwarded = adapted.parametersSchema();
        assertNotNull(forwarded);
        assertNotNull(forwarded.getJSONObject("properties").getJSONObject("methods"));
    }

    @Test
    void 方法数超上限_截取前8个() {
        NativeAgentAuditContext ctx = context();
        ctx.setChunkResolver((parsed, signatures) -> "chunk");
        List<String> ten = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            ten.add("com.foo.Bar.m" + i);
        }
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        args.put("methods", ten);
        // callChain 缺席 → 补码服务返回空 → neverBlank 兜底文本携带 requested 前 8 个
        SupplementMethodsTool bounded = new SupplementMethodsTool(new SupplementMethodService(null, null));
        String out = bounded.execute(args);
        assertNotNull(out);
        assertFalse(out.trim().isEmpty());
        assertFalse(out.contains("m8"), "第 9 个方法应被截断: " + out);
        assertFalse(out.contains("m9"), "第 10 个方法应被截断: " + out);
    }
}
