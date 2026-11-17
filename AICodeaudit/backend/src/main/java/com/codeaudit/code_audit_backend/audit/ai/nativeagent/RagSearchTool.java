package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 本地知识库检索。禁止调用 Dify Dataset。
 *
 * <p>B5 升级：①schema 增加 pathGlob/kind 过滤（Agent 的探索模式是「先定位再精读」，
 * 给它收窄检索面的能力）；②命中输出指针化——path:startLine-endLine + 符号名 + 截断摘录，
 * 引导下一步 read_source_file 精读而非把整块当证据。v1 旧索引无行号元数据时回退纯文本格式。</p>
 */
public final class RagSearchTool implements AgentTool {

    public static final String NAME = "rag_search";
    private static final int EXCERPT_MAX_CHARS = 500;
    private static final AntPathMatcher GLOB = new AntPathMatcher();

    private final RagRetriever ragRetriever;

    public RagSearchTool(RagRetriever ragRetriever) {
        this.ragRetriever = ragRetriever;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return "按项目本地索引检索源码/文档块（BM25 + 同源 embedding），"
                + "返回带行号与符号的定位指针；可用 pathGlob/kind 收窄检索面";
    }

    @Override
    public com.alibaba.fastjson2.JSONObject parametersSchema() {
        com.alibaba.fastjson2.JSONObject query = new com.alibaba.fastjson2.JSONObject();
        query.put("type", "string");
        query.put("description", "检索关键词/问题（必填）");
        com.alibaba.fastjson2.JSONObject topK = new com.alibaba.fastjson2.JSONObject();
        topK.put("type", "integer");
        topK.put("description", "返回条数上限，默认 3");
        com.alibaba.fastjson2.JSONObject minScore = new com.alibaba.fastjson2.JSONObject();
        minScore.put("type", "number");
        minScore.put("description", "混合分阈值（0..1），默认 0.08");
        com.alibaba.fastjson2.JSONObject pathGlob = new com.alibaba.fastjson2.JSONObject();
        pathGlob.put("type", "string");
        pathGlob.put("description", "路径通配过滤，如 **/SecurityConfig* 或 src/main/java/**（可选）");
        com.alibaba.fastjson2.JSONObject kind = new com.alibaba.fastjson2.JSONObject();
        kind.put("type", "string");
        kind.put("description", "文件类别过滤：code/config/doc/frontend（可选）");
        com.alibaba.fastjson2.JSONObject properties = new com.alibaba.fastjson2.JSONObject();
        properties.put("query", query);
        properties.put("topK", topK);
        properties.put("minScore", minScore);
        properties.put("pathGlob", pathGlob);
        properties.put("kind", kind);
        com.alibaba.fastjson2.JSONArray required = new com.alibaba.fastjson2.JSONArray();
        required.add("query");
        com.alibaba.fastjson2.JSONObject schema = new com.alibaba.fastjson2.JSONObject();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("required", required);
        return schema;
    }

    @Override
    public String execute(Map<String, Object> args) {
        if (ragRetriever == null || args == null) {
            return "";
        }
        Object pid = args.get("projectId");
        if (!(pid instanceof Long)) {
            return "";
        }
        String query = args.get("query") != null ? String.valueOf(args.get("query")) : "";
        int topK = 3;
        if (args.get("topK") instanceof Number) {
            topK = ((Number) args.get("topK")).intValue();
        }
        double minScore = 0.08d;
        if (args.get("minScore") instanceof Number) {
            minScore = ((Number) args.get("minScore")).doubleValue();
        }
        String pathGlob = args.get("pathGlob") instanceof String
                ? ((String) args.get("pathGlob")).trim() : null;
        String kind = args.get("kind") instanceof String
                ? ((String) args.get("kind")).trim() : null;
        // 过滤会损失命中，先取 2×topK 再过滤截取
        List<RagHit> hits = ragRetriever.retrieve(new RagQuery((Long) pid, query, topK * 2, minScore));
        List<RagHit> kept = new ArrayList<RagHit>(Math.min(topK, hits.size()));
        for (RagHit hit : hits) {
            if (kept.size() >= topK) {
                break;
            }
            if (pathGlob != null && !pathGlob.isEmpty() && !GLOB.match(pathGlob, hit.getPath())) {
                continue;
            }
            if (kind != null && !kind.isEmpty() && !kind.equalsIgnoreCase(hit.getKind())) {
                continue;
            }
            kept.add(hit);
        }
        return format(kept);
    }

    static String format(List<RagHit> hits) {
        if (hits == null || hits.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("【知识库摘录 ").append(NAME).append("】\n");
        for (int i = 0; i < hits.size(); i++) {
            RagHit hit = hits.get(i);
            sb.append(i + 1).append(". ");
            if (hit.getStartLine() != null) {
                // 指针化：path:start-end (symbols, kind, score)——引导 read_source_file 精读
                sb.append(hit.getPath()).append(':').append(hit.getStartLine())
                        .append('-').append(hit.getEndLine() == null ? hit.getStartLine() : hit.getEndLine());
                if (hit.getSymbols() != null && !hit.getSymbols().isEmpty()) {
                    sb.append(' ').append(joinSymbols(hit));
                }
                sb.append(" (score=").append(String.format("%.2f", hit.getScore())).append(")\n");
                sb.append(excerpt(hit.getText())).append("\n\n");
            } else {
                // v1 索引无行号元数据：回退旧格式（截断防刷屏）
                sb.append(hit.getPath())
                        .append(" (score=").append(String.format("%.2f", hit.getScore())).append(")\n")
                        .append(excerpt(hit.getText())).append("\n\n");
            }
        }
        return sb.toString();
    }

    private static String joinSymbols(RagHit hit) {
        StringBuilder sb = new StringBuilder("(");
        for (int i = 0; i < hit.getSymbols().size() && i < 4; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(hit.getSymbols().get(i));
        }
        return sb.append(')').toString();
    }

    /** 摘录截断（≤500 字符；v1 全文输出会刷屏）。 */
    private static String excerpt(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= EXCERPT_MAX_CHARS ? text : text.substring(0, EXCERPT_MAX_CHARS) + "…";
    }

    static List<RagHit> emptyHits() {
        return java.util.Collections.emptyList();
    }
}
