package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;

/**
 * 压缩骨架提取器——把工具输出中<b>确定性</b>的结构锚点提取为压缩摘要骨架行，
 * 供 {@link ContextCompactor} 中段摘要替代旧「工具名+字符数」元数据行：
 * 中段被压缩后模型仍能保留代码事实（方法签名/调用对/收据引用），
 * 污点传播推理不再从零重推。全部为正则/JSON 解析提取，零 LLM 调用。
 * <p>
 * 锚点依据（输出格式均在构造侧稳定）：
 * <ul>
 *   <li>supplement_methods：{@code ### Frame N …} 头行、{@code 签名: } 签名行、
 *       {@code 【…】} 未找到/引导标记（CallChainCodeExtractor）</li>
 *   <li>expand_frontier / query_callers / query_callees：JSON（nodeKey/direction/total/truncated/edges[]）</li>
 *   <li>verify_no_callers：JSON（method/callSites/zeroHit/hits[].file:lineNo）</li>
 *   <li>read / grep / find（巡检）：首行行尾的 {@code receiptId=<id>} 引用——
 *       audit_pass 收据只存在于 tool 输出文本中，丢了模型被迫重读文件</li>
 *   <li>read_source_file / grep_source（TODO-224 全缺陷常驻挂载）：文件头【path】锚点 /
 *       命中行（path#L行号:）与截断、无命中标记</li>
 * </ul>
 * 无锚点（未知工具/坏 JSON/纯文本）返回 null，由调用方回落旧元数据行。
 */
final class ToolSkeletonExtractor {

    /** 骨架单行上限（签名可含长描述符，高于元数据行的 200）。 */
    static final int SKELETON_LINE_MAX_CHARS = 300;
    /** 单条工具消息的骨架预算（防单条超长输出成为新膨胀源）。 */
    static final int SKELETON_PER_MESSAGE_MAX_CHARS = 600;
    /** 图工具保留的调用方条数上限。 */
    private static final int MAX_GRAPH_EDGES = 6;
    /** verify_no_callers 保留的命中点条数上限。 */
    private static final int MAX_VERIFY_HITS = 5;
    /** grep_source 骨架保留的命中行上限（TODO-224 常驻挂载工具）。 */
    private static final int MAX_GREP_SKELETON_HITS = 6;
    /** 巡检工具首行保留长度。 */
    private static final int FIRST_LINE_MAX_CHARS = 120;
    /** receiptId 标记（单行末尾 [receiptId=id] / 多行首行行尾 receiptId=id 两种形态）。 */
    private static final java.util.regex.Pattern RECEIPT_ID_PATTERN =
            java.util.regex.Pattern.compile("receiptId=([A-Za-z0-9_\\-]+)");

    private ToolSkeletonExtractor() {
    }

    /**
     * 提取一条工具输出的结构骨架。
     *
     * @param toolName    工具名（AgentGraphRunner/PiAgentLoop 均已 setName）
     * @param content     工具原始输出
     * @param budgetChars 骨架字符预算（&le;0 时按 {@link #SKELETON_PER_MESSAGE_MAX_CHARS}）
     * @return 骨架文本（多行）；无锚点返回 null（调用方回落元数据行）
     */
    static String extract(String toolName, String content, int budgetChars) {
        if (toolName == null || content == null || content.trim().isEmpty()) {
            return null;
        }
        int budget = budgetChars > 0 ? budgetChars : SKELETON_PER_MESSAGE_MAX_CHARS;
        switch (toolName) {
            case "supplement_methods":
                return supplementSkeleton(content, budget);
            case "expand_frontier":
            case "query_callers":
            case "query_callees":
                return graphSkeleton(content, budget);
            case "verify_no_callers":
                return verifySkeleton(content, budget);
            case "read":
            case "grep":
            case "find":
                return inspectionSkeleton(toolName, content, budget);
            case "read_source_file":
                return readFileSkeleton(content, budget);
            case "grep_source":
                return grepSourceSkeleton(content, budget);
            default:
                return null;
        }
    }

    /**
     * supplement_methods 骨架：### 头行 + 签名行 + 【】标记（未找到/去重告知）。
     * 省略号行（（完整代码见上方…）/（项目内未找到实现…）正文）不保留——签名行已含事实。
     */
    private static String supplementSkeleton(String content, int budget) {
        java.util.List<String> anchors = new java.util.ArrayList<String>();
        for (String raw : content.split("\n", -1)) {
            String line = raw.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("### ") || line.startsWith("签名:")
                    || (line.startsWith("【") && line.contains("】"))) {
                anchors.add(line);
            }
        }
        return joinAnchors(anchors, budget);
    }

    /**
     * expand_frontier / query_callers / query_callees 骨架：nodeKey + 方向 + 邻接对端签名对（前 MAX_GRAPH_EDGES 条）。
     * 方向箭头与结果 JSON 一致：CALLERS「← 调用者」，CALLEES「→ 被调用者」；缺 direction 的旧结果按 CALLERS 读。
     */
    private static String graphSkeleton(String content, int budget) {
        JSONObject json = parseObjectOrNull(content);
        if (json == null) {
            return null;
        }
        boolean callees = "CALLEES".equalsIgnoreCase(json.getString("direction"));
        java.util.List<String> anchors = new java.util.ArrayList<String>();
        anchors.add("nodeKey=" + json.getString("nodeKey")
                + (callees ? " direction=CALLEES" : "")
                + " total=" + json.getIntValue("total")
                + " truncated=" + json.getBooleanValue("truncated"));
        JSONArray edges = json.getJSONArray("edges");
        if (edges != null) {
            for (int i = 0; i < edges.size() && i < MAX_GRAPH_EDGES; i++) {
                JSONObject edge = edges.getJSONObject(i);
                if (edge == null) {
                    continue;
                }
                // 被调用者方向取 to；调用者方向优先取 from（旧结果只有 from，to 即 nodeKey 本身）
                String peer = callees ? edge.getString("to") : edge.getString("from");
                anchors.add((callees ? "→ " : "← ") + peer + " kind=" + edge.getString("kind"));
            }
        }
        return joinAnchors(anchors, budget);
    }

    /** verify_no_callers 骨架：核查结论 + 命中点（file:lineNo kind）。verdictHint 冗长不保留。 */
    private static String verifySkeleton(String content, int budget) {
        JSONObject json = parseObjectOrNull(content);
        if (json == null) {
            return null;
        }
        java.util.List<String> anchors = new java.util.ArrayList<String>();
        anchors.add("method=" + json.getString("method")
                + " callSites=" + json.getIntValue("callSites")
                + " ambiguousMentions=" + json.getIntValue("ambiguousMentions")
                + " zeroHit=" + json.getBooleanValue("zeroHit"));
        JSONArray hits = json.getJSONArray("hits");
        if (hits != null) {
            for (int i = 0; i < hits.size() && i < MAX_VERIFY_HITS; i++) {
                JSONObject hit = hits.getJSONObject(i);
                if (hit == null) {
                    continue;
                }
                anchors.add("hit " + hit.getString("file") + ":" + hit.getIntValue("lineNo")
                        + " kind=" + hit.getString("kind"));
            }
        }
        return joinAnchors(anchors, budget);
    }

    /**
     * 巡检工具（read/grep/find）骨架：receiptId 引用 + 首行。
     * receiptId 是唯一可靠锚点（audit_pass 收据依赖）——缺失时返回 null 回落元数据行。
     */
    private static String inspectionSkeleton(String toolName, String content, int budget) {
        String firstLine = content.split("\n", -1)[0].trim();
        java.util.regex.Matcher matcher = RECEIPT_ID_PATTERN.matcher(firstLine);
        if (!matcher.find()) {
            return null;
        }
        String receipt = "receiptId=" + matcher.group(1);
        java.util.List<String> anchors = new java.util.ArrayList<String>();
        anchors.add(toolName + " " + receipt);
        // 首行去 receiptId 标记后作为简述（收据已单列，避免重复）
        String brief = capLine(
                firstLine.replaceAll("\\s*\\[?receiptId=[A-Za-z0-9_\\-]+\\]?", ""),
                FIRST_LINE_MAX_CHARS);
        if (!brief.isEmpty()) {
            anchors.add(brief);
        }
        return joinAnchors(anchors, budget);
    }

    /** read_source_file 骨架：首行【path】文件头锚点（TODO-224 常驻挂载；源码正文不进摘要）。 */
    private static String readFileSkeleton(String content, int budget) {
        String firstLine = content.split("\n", -1)[0].trim();
        if (firstLine.startsWith("【") && firstLine.contains("】")) {
            java.util.List<String> anchors = new java.util.ArrayList<String>();
            anchors.add(firstLine);
            return joinAnchors(anchors, budget);
        }
        return null;
    }

    /** grep_source 骨架：命中行（path#L行号:）前 6 条 + 截断/无命中标记行。 */
    private static String grepSourceSkeleton(String content, int budget) {
        java.util.List<String> anchors = new java.util.ArrayList<String>();
        for (String raw : content.split("\n", -1)) {
            String line = raw.trim();
            if (line.isEmpty()) {
                continue;
            }
            boolean hitLine = line.matches("^\\S+#L\\d+:.*");
            boolean marker = line.startsWith("…（") || line.startsWith("无命中");
            if ((hitLine && countHits(anchors) < MAX_GREP_SKELETON_HITS) || marker) {
                anchors.add(line);
            }
        }
        return joinAnchors(anchors, budget);
    }

    /** 已收集的 grep 命中行计数（不含标记行）。 */
    private static int countHits(java.util.List<String> anchors) {
        int hits = 0;
        for (String anchor : anchors) {
            if (anchor.matches("^\\S+#L\\d+:.*")) {
                hits++;
            }
        }
        return hits;
    }

    /** 行拼接 + 双重预算（行帽/总帽）：超预算追加截断标记后停。锚点为空返回 null。 */
    private static String joinAnchors(java.util.List<String> anchors, int budget) {
        if (anchors.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        int total = anchors.size();
        int emitted = 0;
        for (String anchor : anchors) {
            String line = capLine(anchor, SKELETON_LINE_MAX_CHARS);
            if (sb.length() + line.length() + 1 > budget) {
                sb.append("…（骨架超预算截断，共 ").append(total).append(" 处锚点）");
                return sb.toString();
            }
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(line);
            emitted++;
        }
        return emitted > 0 ? sb.toString() : null;
    }

    /** 单行截断（超长加省略号标记）。 */
    private static String capLine(String line, int maxChars) {
        if (line == null) {
            return "";
        }
        String trimmed = line.trim();
        if (trimmed.length() <= maxChars) {
            return trimmed;
        }
        return trimmed.substring(0, maxChars) + "…";
    }

    /** JSON 解析（坏 JSON/错误前缀文案返回 null——回落元数据行）。 */
    private static JSONObject parseObjectOrNull(String content) {
        try {
            return JSONObject.parseObject(content);
        } catch (Exception e) {
            return null;
        }
    }
}
