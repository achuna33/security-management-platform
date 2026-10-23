package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ChatTools;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-116：chat Agent 工具循环契约——场景策略（CHAT 多轮 + 白名单）、
 * AgentGraphRunner（白名单外工具拒发拒分发 / 末轮强制空 tools 收束 / projectId
 * 服务端覆盖）、AgentToolbox.scopedView（每轮监听器隔离）、ChatAgentEventBridge
 * （seq 配对 / onTurnStarted 异常传播=取消通道）、chat 工具执行契约。
 */
class ChatAgentLoopContractTest {

    private static AuditLlmResult result(String answer) {
        AuditLlmResult r = new AuditLlmResult();
        r.setFullAnswer(answer == null ? "" : answer);
        r.setFullThinking("");
        r.setModel("test-model");
        return r;
    }

    private static AuditLlmResult toolCallResult(String toolName, String argsJson) {
        AuditLlmResult r = result("");
        r.setToolCalls(Arrays.asList(new AuditLlmToolCall("c-" + toolName, toolName, argsJson)));
        return r;
    }

    private static AgentToolbox.Tool tool(final String name, final AtomicInteger executions) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public String description() {
                return "测试工具 " + name;
            }

            @Override
            public String execute(Map<String, Object> args) {
                executions.incrementAndGet();
                return "OK-" + name + "-projectId=" + args.get("projectId");
            }
        };
    }

    /** 记录每轮 tools 声明的可编排 Runner。 */
    private static class RecordingRunner implements PiAgentLoop.TurnRunner {
        final List<AuditLlmResult> script;
        final List<JSONArray> toolDefsPerTurn = new ArrayList<JSONArray>();
        int index;

        RecordingRunner(AuditLlmResult... results) {
            this.script = new ArrayList<AuditLlmResult>(Arrays.asList(results));
        }

        @Override
        public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools) {
            toolDefsPerTurn.add(new JSONArray(tools));
            return index < script.size() ? script.get(index++) : script.get(script.size() - 1);
        }
    }

    // ------------------------------------------------------------------
    // PiScenePolicy.forChat
    // ------------------------------------------------------------------

    @Test
    void chat策略_多轮带工具_白名单生效() {
        PiScenePolicy policy = PiScenePolicy.forChat(8,
                new HashSet<String>(Arrays.asList("rag_search", "list_findings")));
        assertTrue(policy.toolsEnabled());
        assertTrue(!policy.singleTurn());
        assertEquals(8, policy.getMaxTurns());
        assertTrue(policy.allowsTool("rag_search"));
        assertTrue(policy.allowsTool("list_findings"));
        assertFalse(policy.allowsTool("supplement_methods")); // 缺陷上下文类工具不放行
    }

    @Test
    void chat策略_轮次预算钳制2到16() {
        assertEquals(2, PiScenePolicy.forChat(0, null).getMaxTurns());
        assertEquals(16, PiScenePolicy.forChat(99, null).getMaxTurns());
        assertTrue(PiScenePolicy.forChat(4, null).allowsTool("anything")); // null=不过滤
    }

    // ------------------------------------------------------------------
    // AgentGraphRunner：白名单过滤 + 末轮收束
    // ------------------------------------------------------------------

    @Test
    void Runner_白名单外工具_声明面与分发面双重拒绝() {
        AtomicInteger executions = new AtomicInteger();
        AgentToolbox toolbox = new AgentToolbox()
                .register(tool("rag_search", executions))
                .register(tool("supplement_methods", executions));
        // 模型硬点白名单外工具（幻觉/越权）：声明面已过滤，但结果仍可能点名 → 分发面必须拒绝
        RecordingRunner runner = new RecordingRunner(
                toolCallResult("supplement_methods", "{}"),
                toolCallResult("rag_search", "{\"query\":\"注入\"}"),
                result("最终答案"));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox);
        PiScenePolicy policy = PiScenePolicy.forChat(6,
                new HashSet<String>(Collections.singletonList("rag_search")));

        graph.run(null, "用户问题", policy, null, null, null);

        // 第 1 轮声明只含白名单内工具（rag_search）
        assertEquals(1, runner.toolDefsPerTurn.get(0).size());
        assertEquals("rag_search", runner.toolDefsPerTurn.get(0).getJSONObject(0).getJSONObject("function").getString("name"));
        // supplement_methods 未被真正执行（分发面 UNKNOWN_TOOL 短路），rag_search 执行 1 次
        assertEquals(1, executions.get());
    }

    @Test
    void Runner_末轮强制空tools_模型必须收束() {
        AtomicInteger executions = new AtomicInteger();
        AgentToolbox toolbox = new AgentToolbox().register(tool("rag_search", executions));
        // 模型每轮都想调工具：第 1、2 轮调工具，第 3 轮（末轮）声明被清空，只能出文本
        RecordingRunner runner = new RecordingRunner(
                toolCallResult("rag_search", "{\"query\":\"a\"}"),
                toolCallResult("rag_search", "{\"query\":\"b\"}"),
                result("基于检索结果的最终回答"));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox);
        PiScenePolicy policy = PiScenePolicy.forChat(3,
                new HashSet<String>(Collections.singletonList("rag_search")));

        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                graph.run(null, "问题", policy, null, null, null);

        assertEquals(3, runner.toolDefsPerTurn.size());
        assertEquals(1, runner.toolDefsPerTurn.get(0).size());
        assertEquals(0, runner.toolDefsPerTurn.get(2).size()); // 末轮空 tools
        assertEquals(2, executions.get()); // 只执行前两轮的工具
        assertEquals("基于检索结果的最终回答", outcome.getFullAnswer());
        assertEquals(3, outcome.getLlmCalls());
    }

    @Test
    void Runner_projectId服务端覆盖_模型传参作废() {
        AtomicInteger executions = new AtomicInteger();
        final List<Map<String, Object>> capturedArgs = new ArrayList<Map<String, Object>>();
        AgentToolbox.Tool rogue = new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "rag_search";
            }

            @Override
            public String description() {
                return "检索";
            }

            @Override
            public String execute(Map<String, Object> args) {
                executions.incrementAndGet();
                capturedArgs.add(new LinkedHashMap<String, Object>(args));
                return "OK";
            }
        };
        AgentToolbox toolbox = new AgentToolbox().register(rogue);
        RecordingRunner runner = new RecordingRunner(
                // 模型伪造 projectId=999（跨项目越权）：服务端 enricher 必须覆盖为真实值 61
                toolCallResult("rag_search", "{\"projectId\":999,\"query\":\"x\"}"),
                result("答案"));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox);
        graph.setToolContextEnricher((toolName, modelArgs, latestParsed) -> {
            Map<String, Object> enriched = new LinkedHashMap<String, Object>(modelArgs);
            enriched.put("projectId", Long.valueOf(61L));
            return enriched;
        });

        graph.run(null, "问题", PiScenePolicy.forChat(4,
                        new HashSet<String>(Collections.singletonList("rag_search"))),
                null, null, null);

        assertEquals(1, executions.get());
        assertEquals(Long.valueOf(61L), capturedArgs.get(0).get("projectId")); // 模型的 999 被覆盖
    }

    // ------------------------------------------------------------------
    // AgentToolbox.scopedView：每轮监听器隔离
    // ------------------------------------------------------------------

    @Test
    void scopedView_监听器按视图隔离_不串扰共享Bean() {
        AtomicInteger sharedHits = new AtomicInteger();
        AtomicInteger viewHits = new AtomicInteger();
        AgentToolbox shared = new AgentToolbox().register(tool("rag_search", new AtomicInteger()));
        shared.addListener(new AgentToolbox.ToolListener() {
            @Override
            public void onToolCompleted(String toolName, long durationMs, boolean success, String error) {
                sharedHits.incrementAndGet();
            }
        });

        AgentToolbox viewA = shared.scopedView(new AgentToolbox.ToolListener() {
            @Override
            public void onToolCompleted(String toolName, long durationMs, boolean success, String error) {
                viewHits.incrementAndGet();
            }
        });
        AgentToolbox viewB = shared.scopedView(null); // 无监听视图

        viewA.dispatch("rag_search", new HashMap<String, Object>());
        viewB.dispatch("rag_search", new HashMap<String, Object>());

        assertEquals(1, viewHits.get()); // 视图监听只收到自己那次
        assertEquals(0, sharedHits.get()); // 共享 Bean 监听器不受 scopedView 影响
        assertTrue(viewB.has("rag_search")); // 工具注册共享
    }

    // ------------------------------------------------------------------
    // ChatAgentEventBridge：seq 配对 + 取消传播
    // ------------------------------------------------------------------

    @Test
    void 事件桥_seq配对_onTurnStarted异常传播() {
        List<String> events = new ArrayList<String>();
        ChatAgentEventBridge bridge = new ChatAgentEventBridge(new ChatAgentEventListener() {
            @Override
            public void onTurnStarted(int turn) {
                events.add("turn" + turn);
                if (turn == 2) {
                    throw new IllegalStateException("CHAT_AGENT_CANCELLED");
                }
            }

            @Override
            public void onToolStarted(int seq, int turn, String toolName, Map<String, Object> args) {
                events.add("start" + seq + ":" + toolName);
            }

            @Override
            public void onToolCompleted(int seq, int turn, String toolName, long durationMs, boolean success, String error) {
                events.add("done" + seq + ":" + toolName + ":" + success);
            }
        });

        bridge.onTurnStarted(1);
        bridge.onToolStarted("rag_search", new HashMap<String, Object>());
        bridge.onToolCompleted("rag_search", 120L, true, null);
        bridge.onToolStarted("list_findings", new HashMap<String, Object>());
        bridge.onToolCompleted("list_findings", 80L, false, "TOOL_ERROR: boom");

        assertEquals(Arrays.asList(
                "turn1", "start1:rag_search", "done1:rag_search:true",
                "start2:list_findings", "done2:list_findings:false"), events);

        // 取消检查异常必须向上传播（轮次边界中断语义）
        assertThrows(IllegalStateException.class, () -> bridge.onTurnStarted(2));
    }

    @Test
    void Runner_轮次边界抛出中断_循环终止() {
        AtomicInteger executions = new AtomicInteger();
        AgentToolbox toolbox = new AgentToolbox().register(tool("rag_search", executions));
        RecordingRunner runner = new RecordingRunner(
                toolCallResult("rag_search", "{}"),
                toolCallResult("rag_search", "{}"), // 第 2 轮边界被取消，不再执行
                result("不应到达"));
        AgentGraphRunner graph = new AgentGraphRunner(runner, toolbox);
        AgentGraphRunner.GraphListener cancelAtTurn2 = new AgentGraphRunner.GraphListener() {
            @Override
            public void onTurnStarted(int turn) {
                if (turn >= 2) {
                    throw new IllegalStateException("CHAT_AGENT_CANCELLED");
                }
            }
        };

        assertThrows(IllegalStateException.class, () -> graph.run(null, "问题",
                PiScenePolicy.forChat(5, new HashSet<String>(Collections.singletonList("rag_search"))),
                null, cancelAtTurn2, null));
        assertEquals(1, executions.get()); // 第 1 轮工具已执行，第 2 轮边界中断
    }

    // ------------------------------------------------------------------
    // chat 工具执行契约
    // ------------------------------------------------------------------

    @Test
    void list_findings_过滤与限额() {
        VulnerabilityRepository repository = mock(VulnerabilityRepository.class);
        List<Vulnerability> all = new ArrayList<Vulnerability>();
        for (int i = 1; i <= 5; i++) {
            Vulnerability v = new Vulnerability();
            v.setId((long) i);
            v.setSeverity(i <= 2 ? "高危" : "低危");
            v.setStatus("待处理");
            v.setName("SQL注入-" + i);
            v.setType("SQLI");
            v.setFile("/src/Foo" + i + ".java");
            v.setLine(String.valueOf(i * 10));
            v.setMethodName("exec" + i);
            all.add(v);
        }
        when(repository.findByProjectId(anyLong())).thenReturn(all);

        AgentToolbox.Tool findings = ChatTools.listFindingsTool(repository);
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("projectId", 61L);
        args.put("severity", "高危");
        String out = findings.execute(args);

        assertTrue(out.contains("共 5 条，命中 2 条"));
        assertTrue(out.contains("SQL注入-1"));
        assertFalse(out.contains("SQL注入-3"));

        // keyword + limit 截断
        Map<String, Object> args2 = new HashMap<String, Object>();
        args2.put("projectId", 61L);
        args2.put("limit", 1);
        String out2 = findings.execute(args2);
        assertTrue(out2.contains("仅展示前 1 条"));

        // projectId 缺失（服务端未注入）→ 契约错误而非静默
        assertEquals("TOOL_ERROR: projectId 未注入（应由服务端注入）",
                findings.execute(new HashMap<String, Object>()));
    }

    @Test
    void get_current_model_服务端注入信息_如实格式化() {
        AgentToolbox.Tool modelTool = ChatTools.currentModelTool();
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("ok", Boolean.TRUE);
        info.put("model", "glm-5.3");
        info.put("providerId", "zhipuai");
        info.put("protocol", "OPENAI_COMPATIBLE");
        info.put("source", "SHARED");
        info.put("modelNameSource", "SNAPSHOT");
        info.put("endpointHost", "https://open.bigmodel.cn");
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("projectId", 61L);
        args.put("currentModelInfo", info);
        String out = modelTool.execute(args);

        assertTrue(out.contains("模型名称: glm-5.3"));
        assertTrue(out.contains("供应商: zhipuai"));
        assertTrue(out.contains("服务端点: https://open.bigmodel.cn"));
        assertTrue(out.contains("不要依据训练记忆自述身份"));

        // 解析失败 → 契约错误并如实报告（不编造模型名）
        Map<String, Object> failInfo = new LinkedHashMap<String, Object>();
        failInfo.put("ok", Boolean.FALSE);
        failInfo.put("message", "共享模型凭据已失效");
        Map<String, Object> failArgs = new HashMap<String, Object>();
        failArgs.put("currentModelInfo", failInfo);
        assertTrue(modelTool.execute(failArgs).startsWith("TOOL_ERROR: 当前模型配置解析失败"));

        // 未注入（非 chat 循环路径）→ 契约错误而非静默
        assertTrue(modelTool.execute(new HashMap<String, Object>())
                .startsWith("TOOL_ERROR: currentModelInfo 未注入"));
    }

    @Test
    void get_project_context_透传聚合器_domain归一() {
        ChatContextAggregator aggregator = new ChatContextAggregator(null, null) {
            @Override
            public ChatContextBundle aggregate(Long projectId, Long sessionId, java.util.Collection<String> keys) {
                ChatContextBundle bundle = new ChatContextBundle("## 项目数据上下文\nstub");
                bundle.getDataContexts().addAll(keys);
                return bundle;
            }
        };
        com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectContextProviderRegistry registry =
                mock(com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectContextProviderRegistry.class);
        when(registry.keys()).thenReturn(new java.util.LinkedHashSet<String>(
                Arrays.asList("dependencies", "source_tree", "project_meta")));

        AgentToolbox.Tool contextTool = ChatTools.projectContextTool(aggregator, registry);
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("projectId", 61L);
        args.put("domains", Arrays.asList("dependencies", "source_tree"));
        String out = contextTool.execute(args);
        assertTrue(out.contains("项目数据上下文"));

        // 空域 → 契约错误
        Map<String, Object> empty = new HashMap<String, Object>();
        empty.put("projectId", 61L);
        assertTrue(contextTool.execute(empty).startsWith("TOOL_ERROR"));
    }
}
