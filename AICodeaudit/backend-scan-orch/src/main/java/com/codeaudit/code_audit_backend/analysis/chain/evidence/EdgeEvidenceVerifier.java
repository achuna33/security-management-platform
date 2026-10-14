package com.codeaudit.code_audit_backend.analysis.chain.evidence;

import com.codeaudit.code_audit_backend.analysis.chain.model.ChainEdgeKind;
import lombok.Builder;
import lombok.Value;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * S4/TODO-072：边级证据守门（INV-5）——LLM 提议边的机械可核性验证。
 * 守门只做机械核验（图已核 / 文件存在 / 片段定位 / 片段与边类型模式相符），
 * 不做深语义判定：宁可放进来的边多标记待判，不可放不可核的边（方案 §3 Non-Goals）。
 * 代码源注入为 {@link CodeSource} 函数接口，生产实现走 codestore 取码，测试用内存源。
 */
public final class EdgeEvidenceVerifier {

    /** 代码按行读取的只读源（key=仓库相对路径 → 行列表；null 表示文件不存在）。 */
    public interface CodeSource {
        List<String> linesOf(String file);
    }

    @Value
    @Builder
    public static class EdgeProposal {
        String fromKey;
        String toKey;
        String kind;
        String evidenceFile;
        Integer evidenceLineStart;
        Integer evidenceLineEnd;
        String evidenceSnippet;
    }

    @Value
    @Builder
    public static class VerifyResult {
        boolean verified;
        /** EXISTING_IN_GRAPH / EVIDENCE_MATCHED / FILE_NOT_FOUND / SNIPPET_NOT_FOUND / KIND_PATTERN_MISMATCH / INVALID */
        String reason;
        /** 图已核时的注记：边在图中已存在，提议仅作佐证。 */
        boolean corroborated;

        static VerifyResult ok(String reason, boolean corroborated) {
            return VerifyResult.builder().verified(true).reason(reason)
                    .corroborated(corroborated).build();
        }

        static VerifyResult reject(String reason) {
            return VerifyResult.builder().verified(false).reason(reason).corroborated(false).build();
        }
    }

    /** 图中已有边的只读视图（from→to 存在即 true）。 */
    public interface ExistingEdgeLookup {
        boolean exists(String fromKey, String toKey);
    }

    private final ExistingEdgeLookup existingEdges;
    private final CodeSource codeSource;

    public EdgeEvidenceVerifier(ExistingEdgeLookup existingEdges, CodeSource codeSource) {
        this.existingEdges = existingEdges;
        this.codeSource = codeSource;
    }

    public VerifyResult verify(EdgeProposal proposal) {
        if (proposal == null || !StringUtils.hasText(proposal.getFromKey())
                || !StringUtils.hasText(proposal.getToKey())) {
            return VerifyResult.reject("INVALID");
        }
        // 1) 图已核：边存在 → 直接佐证通过
        if (existingEdges != null && existingEdges.exists(proposal.getFromKey(), proposal.getToKey())) {
            return VerifyResult.ok("EXISTING_IN_GRAPH", true);
        }
        // 2) 文件存在
        if (!StringUtils.hasText(proposal.getEvidenceFile())) {
            return VerifyResult.reject("FILE_NOT_FOUND");
        }
        List<String> lines = codeSource == null ? null : codeSource.linesOf(proposal.getEvidenceFile());
        if (lines == null) {
            return VerifyResult.reject("FILE_NOT_FOUND");
        }
        // 3) 行区间内定位片段（规范化空白后包含匹配；无片段时要求行号落在文件内）
        if (StringUtils.hasText(proposal.getEvidenceSnippet())) {
            if (!locateSnippet(lines, proposal.getEvidenceLineStart(), proposal.getEvidenceLineEnd(),
                    proposal.getEvidenceSnippet())) {
                return VerifyResult.reject("SNIPPET_NOT_FOUND");
            }
        } else {
            int start = proposal.getEvidenceLineStart() == null ? 1 : proposal.getEvidenceLineStart();
            if (start < 1 || start > lines.size()) {
                return VerifyResult.reject("SNIPPET_NOT_FOUND");
            }
        }
        // 4) 片段与 kind 的轻量模式相符（REFLECTION 字符串目标匹配等；UNKNOWN/其余仅过 1-3）
        String kind = proposal.getKind() == null ? ChainEdgeKind.UNKNOWN.name() : proposal.getKind();
        if (!kindPatternMatches(kind, evidenceText(lines, proposal), proposal)) {
            return VerifyResult.reject("KIND_PATTERN_MISMATCH");
        }
        return VerifyResult.ok("EVIDENCE_MATCHED", false);
    }

    private static boolean locateSnippet(List<String> lines, Integer lineStart, Integer lineEnd,
                                         String snippet) {
        String normalized = normalize(snippet);
        if (normalized.isEmpty()) {
            return false;
        }
        int from = lineStart == null ? 1 : Math.max(1, lineStart);
        int to = lineEnd == null ? lines.size() : Math.min(lines.size(), lineEnd);
        StringBuilder window = new StringBuilder();
        for (int i = from; i <= to; i++) {
            window.append(normalize(lines.get(i - 1))).append('\n');
            // 从 from 起的滑动窗口包含匹配（片段可能跨行）
        }
        // 简单策略：区间整体拼接包含，或逐行包含（单行片段）
        if (window.toString().contains(normalized)) {
            return true;
        }
        for (String line : lines) {
            if (normalize(line).contains(normalized)) {
                return true;
            }
        }
        // 行区间为空/太窄时退化为全文件逐行匹配已覆盖；仍未中则不通过
        return window.length() > 0 && window.toString().contains(normalized.replace('\n', ' '));
    }

    private static String evidenceText(List<String> lines, EdgeProposal proposal) {
        int from = proposal.getEvidenceLineStart() == null ? 1 : Math.max(1, proposal.getEvidenceLineStart());
        int to = proposal.getEvidenceLineEnd() == null ? Math.min(lines.size(), from + 4)
                : Math.min(lines.size(), proposal.getEvidenceLineEnd());
        StringBuilder sb = new StringBuilder();
        for (int i = from; i <= to && i <= lines.size(); i++) {
            sb.append(lines.get(i - 1)).append('\n');
        }
        return sb.toString();
    }

    private static boolean kindPatternMatches(String kind, String text, EdgeProposal proposal) {
        if (!StringUtils.hasText(text)) {
            return false;
        }
        String lowered = text.toLowerCase(Locale.ROOT);
        String toKey = proposal.getToKey() == null ? "" : proposal.getToKey().toLowerCase(Locale.ROOT);
        if (ChainEdgeKind.REFLECTION.name().equals(kind)) {
            boolean reflectionApi = lowered.contains("forname") || lowered.contains("getmethod")
                    || lowered.contains("getdeclaredmethod") || lowered.contains("class(")
                    || lowered.contains("new instance") || lowered.contains("__invoke")
                    || lowered.contains("call_user_func");
            // 反射字符串的目标是类：匹配 toKey 的类名部分（# 前），非方法名
            String classPart = toKey.contains("#") ? toKey.substring(0, toKey.indexOf('#')) : toKey;
            String classTail = classPart.substring(classPart.lastIndexOf('.') + 1);
            boolean targetMatched = !StringUtils.hasText(toKey)
                    || lowered.contains(classTail) || lowered.contains(classPart);
            return reflectionApi && targetMatched;
        }
        if (ChainEdgeKind.ROUTE_BINDING.name().equals(kind)) {
            return lowered.contains("mapping") || lowered.contains("route")
                    || lowered.contains("controller") || lowered.contains("server")
                    || lowered.contains("addget") || lowered.contains("addpost");
        }
        if (ChainEdgeKind.CALLBACK_REG.name().equals(kind)) {
            return lowered.contains("listener") || lowered.contains("callback")
                    || lowered.contains("subscribe") || lowered.contains("on(")
                    || lowered.contains("addEventListener".toLowerCase(Locale.ROOT));
        }
        if (ChainEdgeKind.STATIC_CALL.name().equals(kind)
                || ChainEdgeKind.DYNAMIC_DISPATCH.name().equals(kind)) {
            // 调用形：目标方法名出现在证据中
            return !StringUtils.hasText(toKey) || lowered.contains(methodNameOf(toKey));
        }
        // UNKNOWN / STORAGE_MEDIATED / EVAL_INCLUDE / AGENT_INFERRED：仅过 1-3
        return true;
    }

    private static String methodNameOf(String key) {
        int hash = key.indexOf('#');
        int paren = key.indexOf('(');
        String name;
        if (hash >= 0) {
            // file#method 形态（PHP/JS 家族）
            name = key.substring(hash + 1, paren > hash ? paren : key.length());
        } else if (paren > 0) {
            // TODO-134：JVM 逻辑签名（a.b.C.m(描述符)）——取 '(' 前最后一段即方法名；
            // 原实现把整键当方法名，证据行永不含完整签名小写串，Java 项目 STATIC_CALL 全灭
            String head = key.substring(0, paren);
            int dot = head.lastIndexOf('.');
            name = dot >= 0 ? head.substring(dot + 1) : head;
        } else {
            name = key;
        }
        return name.toLowerCase(Locale.ROOT);
    }

    private static String shortTail(String key) {
        String name = methodNameOf(key);
        int dot = name.lastIndexOf('.');
        return dot >= 0 && dot < name.length() - 1 ? name.substring(dot + 1) : name;
    }

    private static String normalize(String text) {
        return text == null ? "" : text.replaceAll("\\s+", " ").trim();
    }

    /** 内存代码源（测试与小型回放用）。 */
    public static final class InMemoryCodeSource implements CodeSource {
        private final Map<String, List<String>> files = new ConcurrentHashMap<String, List<String>>();

        public InMemoryCodeSource add(String file, String... lines) {
            files.put(file, new ArrayList<String>(java.util.Arrays.asList(lines)));
            return this;
        }

        @Override
        public List<String> linesOf(String file) {
            return files.get(file);
        }
    }
}
