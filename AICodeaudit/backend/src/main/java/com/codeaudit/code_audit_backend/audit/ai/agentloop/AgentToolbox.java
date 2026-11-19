package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * S9/TODO-077 Phase A：统一 Agent 工具注册表（AgentToolbox）——运行时无关的公共工具层。
 * <p>
 * 一份工具实现，两个运行时（NativeAgentRuntime 与 PiAgentLoop）都能挂载：
 * definitions() 产出模型侧工具声明（OpenAI 兼容 function 形态），
 * dispatch() 统一分发 + 未注册拒绝 + 工具级观测回调（toolStarted/toolCompleted，
 * S4 前端工具时间线与台账取数的同构数据源）。
 * 观测缝对齐 PiAgentLoop.ExecutionListener 语义，S9 Phase B 直接桥接。
 */
@Slf4j
public class AgentToolbox {

    /** 工具执行观测（双运行时同构数据源）。 */
    public interface ToolListener {
        default void onToolStarted(String toolName, Map<String, Object> args) { }

        default void onToolCompleted(String toolName, long durationMs, boolean success, String error) { }
    }

    /** 运行时无关的工具契约（NativeAgent AgentTool 与 Pi 工具的共同抽象）。 */
    public interface Tool {
        String name();

        String description();

        /** 参数 JSON Schema 片段（可为 null → 无参工具）。 */
        default JSONObject parametersSchema() {
            return null;
        }

        String execute(Map<String, Object> args);
    }

    private final Map<String, Tool> tools = new LinkedHashMap<String, Tool>();
    private final CopyOnWriteArrayList<ToolListener> listeners = new CopyOnWriteArrayList<ToolListener>();

    public AgentToolbox register(Tool tool) {
        if (tool == null || tool.name() == null || tool.name().trim().isEmpty()) {
            throw new IllegalArgumentException("工具必须携带非空 name");
        }
        tools.put(tool.name(), tool);
        return this;
    }

    public AgentToolbox addListener(ToolListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
        return this;
    }

    /**
     * 每次运行的作用域视图：共享同一份工具注册（工具实现无状态），监听器独立。
     * 共享 Spring Bean 工具箱上直接 addListener 会跨会话串扰——chat 循环每轮
     * 经此视图挂自己的 SSE 观测桥，运行结束视图即弃。
     */
    public AgentToolbox scopedView(ToolListener perRunListener) {
        AgentToolbox view = new AgentToolbox();
        view.tools.putAll(this.tools);
        if (perRunListener != null) {
            view.listeners.add(perRunListener);
        }
        return view;
    }

    public boolean has(String name) {
        return tools.containsKey(name);
    }

    /** 模型侧工具声明（function 定义数组）。 */
    public JSONArray definitions() {
        return definitions(null);
    }

    /** 白名单过滤版：allowedTools 为 null 时全量（场景策略 PiScenePolicy.allowedTools）。 */
    public JSONArray definitions(java.util.Set<String> allowedTools) {
        JSONArray definitions = new JSONArray();
        for (Tool tool : tools.values()) {
            if (allowedTools != null && !allowedTools.contains(tool.name())) {
                continue;
            }
            JSONObject function = new JSONObject();
            function.put("name", tool.name());
            function.put("description", tool.description());
            JSONObject params = tool.parametersSchema();
            function.put("parameters", params != null ? params : emptyObjectSchema());
            JSONObject entry = new JSONObject();
            entry.put("type", "function");
            entry.put("function", function);
            definitions.add(entry);
        }
        return definitions;
    }

    /** 统一分发：未注册拒绝（不静默）、异常捕获为错误结果、观测回调。 */
    public String dispatch(String name, Map<String, Object> args) {
        Tool tool = tools.get(name);
        Map<String, Object> safeArgs = args == null ? new LinkedHashMap<String, Object>() : args;
        if (tool == null) {
            String error = "UNKNOWN_TOOL: " + name + "（未注册，可用：" + tools.keySet() + "）";
            for (ToolListener listener : listeners) {
                listener.onToolCompleted(name, 0, false, error);
            }
            return error;
        }
        for (ToolListener listener : listeners) {
            listener.onToolStarted(name, safeArgs);
        }
        long start = System.currentTimeMillis();
        try {
            String result = tool.execute(safeArgs);
            for (ToolListener listener : listeners) {
                listener.onToolCompleted(name, System.currentTimeMillis() - start, true, null);
            }
            return result;
        } catch (Exception e) {
            String error = "TOOL_ERROR: " + e.getMessage();
            log.warn("AgentToolbox 工具执行失败 name={}: {}", name, e.getMessage());
            for (ToolListener listener : listeners) {
                listener.onToolCompleted(name, System.currentTimeMillis() - start, false, error);
            }
            return error;
        }
    }

    private static JSONObject emptyObjectSchema() {
        JSONObject schema = new JSONObject();
        schema.put("type", "object");
        schema.put("properties", new JSONObject());
        return schema;
    }

    /**
     * 工具输出字符上限（对齐 NATIVE 内循环 applyCharCap 语义）：
     * 超限截断并尾注提示，防止工具直出超长内容撑爆模型上下文。
     */
    public static String capOutput(String output, int maxChars) {
        return capOutput(output, maxChars, ClipMode.HEAD);
    }

    /**
     * W0/TODO-165：截断模式。HEAD=保头（既有语义，尾注提示）；
     * HEAD_TAIL=保头 25% + 保尾 75%，中间插截断标记——技能/契约类文档的输出
     * 契约（字段要求、提交格式）在尾部，单侧保头会恰好裁掉契约段。
     */
    public enum ClipMode { HEAD, HEAD_TAIL }

    public static String capOutput(String output, int maxChars, ClipMode mode) {
        if (output == null || maxChars <= 0 || output.length() <= maxChars) {
            return output;
        }
        if (output.trim().startsWith("{")) {
            try {
                JSONObject root = JSONObject.parseObject(output);
                if (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch.KIND.equals(root.getString("kind"))
                        && root.getIntValue("contractVersion") == 2) {
                    com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch batch = JSONObject.parseObject(output,
                            com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch.class);
                    if (batch.getSources() != null) return batch.encodeWithin(maxChars);
                    String failure = "{\"contractVersion\":2,\"resolution\":\"ERROR\",\"reasonCode\":\"DELIVERY_INVALID\"}";
                    return failure.length() <= maxChars ? failure : maxChars >= 2 ? "{}" : "0";
                }
                if ("source_evidence".equals(root.getString("kind")) && root.getIntValue("contractVersion") == 2) {
                    int lower = 0;
                    int upper = root.getString("content") == null ? 0 : root.getString("content").length();
                    String best = null;
                    while (lower <= upper) {
                        int middle = lower + (upper - lower) / 2;
                        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle bundle =
                                JSONObject.parseObject(output,
                                        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.class);
                        bundle.limitContent(middle);
                        String encoded = JSONObject.toJSONString(bundle);
                        if (encoded.length() <= maxChars) {
                            best = encoded;
                            lower = middle + 1;
                        } else {
                            upper = middle - 1;
                        }
                    }
                    if (best != null) {
                        return best;
                    }
                    String failure = "{\"contractVersion\":2,\"resolution\":\"ERROR\",\"reasonCode\":\"DELIVERY_LIMIT\"}";
                    return failure.length() <= maxChars ? failure : maxChars >= 2 ? "{}" : "0";
                }
            } catch (RuntimeException ignored) {
            }
        }
        if (mode == ClipMode.HEAD_TAIL) {
            String marker = "\n[...已截断 " + (output.length() - maxChars)
                    + " 字符（保留头尾两段，中部省略）...]\n";
            int bodyLimit = Math.max(0, maxChars - marker.length());
            int headLen = Math.max(0, bodyLimit / 4);
            int tailLen = Math.max(0, bodyLimit - headLen);
            if (headLen + tailLen >= output.length()) {
                return output;
            }
            return output.substring(0, headLen) + marker
                    + output.substring(output.length() - tailLen);
        }
        String notice = "\n\n【工具输出已达字符上限（" + maxChars
                + "），其余内容请在下一轮以更精确的点名继续请求】";
        int bodyLimit = Math.max(0, maxChars - notice.length());
        return output.substring(0, bodyLimit) + notice;
    }

    /** W0/TODO-165：注册清单即白名单的单一事实源——消除运行时侧硬编码副本的漂移面。 */
    public java.util.Set<String> toolNames() {
        return new java.util.LinkedHashSet<String>(tools.keySet());
    }
}
