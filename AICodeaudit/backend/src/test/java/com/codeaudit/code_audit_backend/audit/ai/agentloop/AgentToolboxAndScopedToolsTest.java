package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.AgentTool;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.tools.UnitScopedTools;
import com.alibaba.fastjson2.JSONArray;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S9 Phase A（AgentToolbox 双宿主/定义/分发/观测）+ S8 巡检纪律（UnitScopedTools 越界拒绝）。
 */
class AgentToolboxAndScopedToolsTest {

    private static AgentToolbox.Tool tool(final String name, final String result) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public String description() {
                return name + " 工具";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return result;
            }
        };
    }

    @Test
    void 注册表_定义与分发_未注册拒绝不静默() {
        AgentToolbox toolbox = new AgentToolbox()
                .register(tool("supplement_methods", "OK-SUPPLEMENT"));
        JSONArray definitions = toolbox.definitions();
        assertEquals(1, definitions.size());
        assertEquals("supplement_methods", definitions.getJSONObject(0).getJSONObject("function").getString("name"));
        assertTrue(toolbox.has("supplement_methods"));

        Map<String, Object> args = new LinkedHashMap<String, Object>();
        args.put("signatures", Arrays.asList("com.foo.Bar#baz"));
        assertEquals("OK-SUPPLEMENT", toolbox.dispatch("supplement_methods", args));
        String unknown = toolbox.dispatch("not_registered", args);
        assertTrue(unknown.startsWith("UNKNOWN_TOOL"));
    }

    @Test
    void 分发_异常捕获为错误结果_观测回调双钩子() {
        AtomicInteger started = new AtomicInteger();
        AtomicReference<String> completedError = new AtomicReference<String>();
        AtomicInteger completedCount = new AtomicInteger();
        AgentToolbox toolbox = new AgentToolbox()
                .register(new AgentToolbox.Tool() {
                    @Override
                    public String name() {
                        return "boom";
                    }

                    @Override
                    public String description() {
                        return "总炸的工具";
                    }

                    @Override
                    public String execute(Map<String, Object> args) {
                        throw new IllegalStateException("炸了");
                    }
                })
                .addListener(new AgentToolbox.ToolListener() {
                    @Override
                    public void onToolStarted(String toolName, Map<String, Object> args) {
                        started.incrementAndGet();
                    }

                    @Override
                    public void onToolCompleted(String toolName, long durationMs, boolean success, String error) {
                        completedCount.incrementAndGet();
                        if (!success) {
                            completedError.set(error);
                        }
                    }
                });
        String result = toolbox.dispatch("boom", null);
        assertTrue(result.startsWith("TOOL_ERROR"));
        assertEquals(1, started.get());
        assertEquals(1, completedCount.get());
        assertTrue(completedError.get().contains("炸了"));
    }

    @Test
    void 双宿主适配_AgentTool与统一Tool互转() {
        AgentTool nativeTool = new AgentTool() {
            @Override
            public String name() {
                return "supplement_methods";
            }

            @Override
            public String description() {
                return "进程内补码";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "FROM-NATIVE";
            }
        };
        // Native → 统一 → Toolbox
        AgentToolbox.Tool unified = AgentToolAdapter.fromAgentTool(nativeTool);
        assertEquals("supplement_methods", unified.name());
        assertEquals("FROM-NATIVE", unified.execute(new HashMap<String, Object>()));

        // 统一 → Native（反向挂回）
        AgentTool back = AgentToolAdapter.toAgentTool(tool("t", "FROM-UNIFIED"));
        assertEquals("t", back.name());
        assertEquals("FROM-UNIFIED", back.execute(null));
    }

    // ------------------------------------------------------------------
    // S8：单元域白名单装饰器
    // ------------------------------------------------------------------

    @Test
    void 巡检域_read域内放行_越界SCOPE_DENIED并留痕() {
        AgentTool readTool = new AgentTool() {
            @Override
            public String name() {
                return "read";
            }

            @Override
            public String description() {
                return "读文件";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "FILE-CONTENT";
            }
        };
        UnitScopedTools scoped = new UnitScopedTools(readTool,
                new HashSet<String>(Arrays.asList("src/main/java/com/foo/Pay.java",
                        "src/main/java/com/foo/")));

        Map<String, Object> args = new HashMap<String, Object>();
        args.put("path", "src/main/java/com/foo/Pay.java");
        assertEquals("FILE-CONTENT", scoped.execute(args));

        args.put("path", "src/main/java/com/foo/Order.java"); // 目录前缀内
        assertEquals("FILE-CONTENT", scoped.execute(args));

        args.put("path", "src/main/java/com/other/Secret.java"); // 越界
        assertEquals(UnitScopedTools.DENIED_RESULT, scoped.execute(args));
        assertEquals(1, scoped.getDenials().size());
        assertTrue(scoped.getDenials().get(0).contains("com/other/Secret.java"));

        // rebind 切换单元域后原越界路径放行
        scoped.rebindScope(new HashSet<String>(Arrays.asList("src/main/java/com/other/")));
        assertEquals("FILE-CONTENT", scoped.execute(args));
        assertFalse(scoped.getDenials().isEmpty());
    }

    @Test
    void 巡检域_非域校验工具直通() {
        AgentTool submitTool = new AgentTool() {
            @Override
            public String name() {
                return "submit_findings";
            }

            @Override
            public String description() {
                return "提交发现";
            }

            @Override
            public String execute(Map<String, Object> args) {
                return "SUBMITTED";
            }
        };
        UnitScopedTools scoped = new UnitScopedTools(submitTool,
                new HashSet<String>(Collections.<String>emptyList()));
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("path", "任何路径");
        assertEquals("SUBMITTED", scoped.execute(args));
        assertTrue(scoped.getDenials().isEmpty());
    }
}
