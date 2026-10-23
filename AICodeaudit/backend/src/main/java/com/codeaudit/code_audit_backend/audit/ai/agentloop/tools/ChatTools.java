package com.codeaudit.code_audit_backend.audit.ai.agentloop.tools;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator;
import com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectContextProviderRegistry;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;

import java.util.List;
import java.util.Map;

/**
 * chat Agent 工具循环的工具集（chat-agent-loop 开关开启时挂载）。
 * <p>
 * 与审计工具箱（{@code auditAgentToolbox}）的分野：chat 工具不依赖缺陷审计上下文
 * （NativeAgentAuditContext/调用链），只做项目级只读检索——RAG 知识库、项目数据域、
 * 漏洞台账，外加当前对话模型配置查询。projectId 一律由服务端 ToolContextEnricher
 * 注入并覆盖模型传参（模型参数不可信，不得跨项目检索）。
 */
public final class ChatTools {

    private ChatTools() {
    }

    /**
     * 当前对话模型查询：返回服务端实时解析的模型配置（模型名/供应商/协议/来源）。
     * <p>
     * 信息由服务端 ToolContextEnricher 以 {@code currentModelInfo} 键权威注入
     * （与 projectId 同一收口：模型传参一律作废）——模型自述身份不可信
     * （API 服务的模型看不到自身 model 参数，训练记忆自报常出错），本工具给模型
     * 一个可核实的实时事实源，被问"你是什么模型"时据实回答。
     */
    public static AgentToolbox.Tool currentModelTool() {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "get_current_model";
            }

            @Override
            public String description() {
                return "查询当前对话实际使用的 AI 模型与供应商（服务端实时配置的权威事实，不是你的训练记忆）。"
                        + "当用户询问你是什么模型/哪家公司开发/当前用的什么模型时，必须先调用本工具，"
                        + "并依据返回结果如实回答，不要凭记忆自报身份。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                schema.put("properties", new JSONObject());
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Object info = args != null ? args.get("currentModelInfo") : null;
                if (!(info instanceof Map)) {
                    return "TOOL_ERROR: currentModelInfo 未注入（应由服务端注入）";
                }
                Map<?, ?> map = (Map<?, ?>) info;
                Object ok = map.get("ok");
                if (!Boolean.TRUE.equals(ok)) {
                    return "TOOL_ERROR: 当前模型配置解析失败："
                            + nz(String.valueOf(map.get("message")))
                            + "（此时请如实告知无法确认当前模型，建议查看平台设置→模型与密钥）";
                }
                StringBuilder sb = new StringBuilder();
                sb.append("【当前对话模型（服务端权威配置，实时读取）】\n");
                sb.append("- 模型名称: ").append(nz(String.valueOf(map.get("model")))).append("\n");
                sb.append("- 供应商: ").append(nz(String.valueOf(map.get("providerId")))).append("\n");
                sb.append("- 接入协议: ").append(nz(String.valueOf(map.get("protocol")))).append("\n");
                sb.append("- 配置来源: ").append(nz(String.valueOf(map.get("source"))));
                Object modelSource = map.get("modelNameSource");
                if (modelSource != null && !String.valueOf(modelSource).trim().isEmpty()) {
                    sb.append("（模型名来源: ").append(modelSource).append("）");
                }
                sb.append("\n");
                Object host = map.get("endpointHost");
                if (host != null && !String.valueOf(host).trim().isEmpty()) {
                    sb.append("- 服务端点: ").append(host).append("\n");
                }
                sb.append("回答\"你是什么模型\"时请以上述服务端配置为准，不要依据训练记忆自述身份。");
                return sb.toString();
            }
        };
    }

    /** 项目数据域检索：包装 ChatContextAggregator（与技能注入同一数据源，口径一致）。 */
    public static AgentToolbox.Tool projectContextTool(ChatContextAggregator aggregator,
                                                       ProjectContextProviderRegistry registry) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "get_project_context";
            }

            @Override
            public String description() {
                java.util.List<String> keys = new java.util.ArrayList<String>();
                if (registry != null && registry.keys() != null) {
                    keys.addAll(registry.keys());
                }
                return "读取当前项目的确定性数据上下文（服务端真实数据，非推测）。可用数据域："
                        + keys + "。一次可请求多个域。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject domains = new JSONObject();
                domains.put("type", "array");
                domains.put("description", "要读取的数据域列表，如 [\"dependencies\",\"source_tree\"]");
                JSONObject items = new JSONObject();
                items.put("type", "string");
                domains.put("items", items);
                JSONObject properties = new JSONObject();
                properties.put("domains", domains);
                JSONArray required = new JSONArray();
                required.add("domains");
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                schema.put("properties", properties);
                schema.put("required", required);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Object pid = args != null ? args.get("projectId") : null;
                if (!(pid instanceof Long)) {
                    return "TOOL_ERROR: projectId 未注入（应由服务端注入）";
                }
                JSONArray domains = args.get("domains") instanceof JSONArray
                        ? (JSONArray) args.get("domains")
                        : toDomainArray(args.get("domains"));
                if (domains.isEmpty()) {
                    return "TOOL_ERROR: domains 不能为空";
                }
                java.util.List<String> domainKeys = new java.util.ArrayList<String>();
                for (Object item : domains) {
                    if (item != null && !String.valueOf(item).trim().isEmpty()) {
                        domainKeys.add(String.valueOf(item).trim());
                    }
                }
                ChatContextAggregator.ChatContextBundle bundle = aggregator.aggregate(
                        (Long) pid, null, domainKeys);
                if (bundle == null || bundle.getMarkdown() == null
                        || bundle.getMarkdown().trim().isEmpty()) {
                    return "（无可注入数据：请求的数据域均未产出，可能项目尚未扫描或域不存在）";
                }
                return bundle.getMarkdown();
            }
        };
    }

    /** 漏洞台账查询：项目级只读检索（severity/status/keyword 过滤 + limit 截断）。 */
    public static AgentToolbox.Tool listFindingsTool(VulnerabilityRepository repository) {
        return new AgentToolbox.Tool() {
            @Override
            public String name() {
                return "list_findings";
            }

            @Override
            public String description() {
                return "查询当前项目的漏洞台账（SAST 扫描结果 + AI 审计结论）。支持按严重程度/状态/"
                        + "关键词过滤；返回 id、类型、位置、严重程度、状态与 AI 结论摘要。";
            }

            @Override
            public JSONObject parametersSchema() {
                JSONObject severity = new JSONObject();
                severity.put("type", "string");
                severity.put("description", "严重程度过滤，如 高危/中危/低危（可选）");
                JSONObject status = new JSONObject();
                status.put("type", "string");
                status.put("description", "状态过滤，如 待处理/已处理（可选）");
                JSONObject keyword = new JSONObject();
                keyword.put("type", "string");
                keyword.put("description", "漏洞名称/类型/文件路径关键词（可选）");
                JSONObject limit = new JSONObject();
                limit.put("type", "integer");
                limit.put("description", "返回条数上限，默认 10，最大 50");
                JSONObject properties = new JSONObject();
                properties.put("severity", severity);
                properties.put("status", status);
                properties.put("keyword", keyword);
                properties.put("limit", limit);
                JSONObject schema = new JSONObject();
                schema.put("type", "object");
                schema.put("properties", properties);
                return schema;
            }

            @Override
            public String execute(Map<String, Object> args) {
                Object pid = args != null ? args.get("projectId") : null;
                if (!(pid instanceof Long)) {
                    return "TOOL_ERROR: projectId 未注入（应由服务端注入）";
                }
                String severity = str(args.get("severity"));
                String status = str(args.get("status"));
                String keyword = str(args.get("keyword"));
                int limit = 10;
                if (args.get("limit") instanceof Number) {
                    limit = ((Number) args.get("limit")).intValue();
                }
                limit = Math.max(1, Math.min(limit, 50));
                List<Vulnerability> all = repository.findByProjectId((Long) pid);
                if (all == null || all.isEmpty()) {
                    return "（项目暂无漏洞记录：尚未扫描或无发现）";
                }
                StringBuilder body = new StringBuilder();
                int total = 0;
                int matched = 0;
                for (Vulnerability v : all) {
                    if (v == null) {
                        continue;
                    }
                    total++;
                    if (severity != null && !severity.equalsIgnoreCase(nz(v.getSeverity()))) {
                        continue;
                    }
                    if (status != null && !status.equalsIgnoreCase(nz(v.getStatus()))) {
                        continue;
                    }
                    if (keyword != null && !containsKeyword(v, keyword)) {
                        continue;
                    }
                    matched++;
                    if (matched > limit) {
                        continue;
                    }
                    body.append(matched).append(". #").append(v.getId())
                            .append(" [").append(nz(v.getSeverity())).append("/").append(nz(v.getStatus())).append("] ")
                            .append(nz(v.getName())).append("（").append(nz(v.getType())).append("）\n")
                            .append("   位置: ").append(nz(v.getFile())).append(":").append(nz(v.getLine()))
                            .append(" @ ").append(nz(v.getMethodName())).append("\n");
                    String conclusion = v.getAiAuditConclusion();
                    if (conclusion != null && !conclusion.trim().isEmpty()) {
                        String c = conclusion.trim();
                        body.append("   AI 结论: ").append(c.length() > 120 ? c.substring(0, 120) + "…" : c).append("\n");
                    }
                }
                if (matched == 0) {
                    return "（项目共 " + total + " 条漏洞，无符合条件的记录）";
                }
                StringBuilder sb = new StringBuilder();
                sb.append("【项目漏洞台账：共 ").append(total).append(" 条，命中 ").append(matched).append(" 条】\n");
                sb.append(body);
                if (matched > limit) {
                    sb.append("…（命中 ").append(matched).append(" 条，仅展示前 ").append(limit).append(" 条）\n");
                }
                return sb.toString();
            }
        };
    }

    private static JSONArray toDomainArray(Object raw) {
        JSONArray out = new JSONArray();
        if (raw instanceof List) {
            for (Object item : (List<?>) raw) {
                if (item != null) {
                    out.add(String.valueOf(item));
                }
            }
        } else if (raw instanceof String) {
            for (String item : ((String) raw).split("[,\\s]+")) {
                if (!item.trim().isEmpty()) {
                    out.add(item.trim());
                }
            }
        }
        return out;
    }

    private static String str(Object raw) {
        if (raw == null) {
            return null;
        }
        String s = String.valueOf(raw).trim();
        return s.isEmpty() ? null : s;
    }

    private static String nz(String s) {
        return s != null ? s : "";
    }

    private static boolean containsKeyword(Vulnerability v, String keyword) {
        String k = keyword.toLowerCase();
        return nz(v.getName()).toLowerCase().contains(k)
                || nz(v.getType()).toLowerCase().contains(k)
                || nz(v.getFile()).toLowerCase().contains(k)
                || nz(v.getDescription()).toLowerCase().contains(k);
    }
}
