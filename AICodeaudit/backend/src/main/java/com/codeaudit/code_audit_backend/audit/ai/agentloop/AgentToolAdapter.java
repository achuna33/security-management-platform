package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.AgentTool;
import com.alibaba.fastjson2.JSONObject;

import java.util.Map;

/**
 * S9/TODO-077 Phase A：双宿主工具适配器——把 NativeAgent 侧 {@link AgentTool} SPI
 * （supplement_methods、RagSearchTool、S4 图工具等）适配进统一 {@link AgentToolbox}。
 * 效果：一份工具实现，NativeAgentRuntime 与 PiAgentLoop 两侧共用（方案 §4.1-2），
 * 新增工具只写一次，S4/S8 的工具注册与本方案排期互不阻塞。
 */
public final class AgentToolAdapter {

    private AgentToolAdapter() {
    }

    /** NativeAgent AgentTool → 统一 Tool（挂进 AgentToolbox）。 */
    public static AgentToolbox.Tool fromAgentTool(final AgentTool agentTool) {
        if (agentTool == null) {
            throw new IllegalArgumentException("agentTool must not be null");
        }
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return agentTool.name();
            }

            @Override
            public String description() {
                return agentTool.description();
            }

            @Override
            public JSONObject parametersSchema() {
                return agentTool.parametersSchema();
            }

            @Override
            public String execute(Map<String, Object> args) {
                return agentTool.execute(args);
            }
        };
    }

    /** 反向：统一 Tool → NativeAgent AgentTool（Pi 侧工具挂回 Native 宿主）。 */
    public static AgentTool toAgentTool(final AgentToolbox.Tool tool) {
        if (tool == null) {
            throw new IllegalArgumentException("tool must not be null");
        }
        return new AgentTool() {
            @Override
            public String name() {
                return tool.name();
            }

            @Override
            public String description() {
                return tool.description();
            }

            @Override
            public JSONObject parametersSchema() {
                return tool.parametersSchema();
            }

            @Override
            public String execute(Map<String, Object> args) {
                return tool.execute(args);
            }
        };
    }
}
