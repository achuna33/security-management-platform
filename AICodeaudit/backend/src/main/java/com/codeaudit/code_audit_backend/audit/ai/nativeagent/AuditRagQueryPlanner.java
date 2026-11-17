package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 审计场景 RAG 预取的查询规划器（A4）。
 *
 * <p>原实现用审计 prompt 头 600 + 尾 600 字符当检索查询——prompt 里包含待审代码本身
 * 与大量模板指令，top 命中大概率是正在审的文件（白占 topK 坑位）。本类从审计上下文的
 * 结构化字段构造查询锚点（漏洞类型 + sink + 链上类名/方法名/文件名），并产出
 * 「调用链已包含文件」的排除集——预取只服务增量信息（兄弟实现/安全配置/同文件上下文），
 * 正在审的代码由调用链本体供给，不经 RAG。</p>
 */
public final class AuditRagQueryPlanner {

    /** 查询锚点长度上限（锚点是标识符短语，不是自然语言，超长只稀释 BM25 区分度）。 */
    private static final int MAX_QUERY_CHARS = 600;
    /** 参与锚点的帧数上限（链上帧多为同方法族，取代表即可）。 */
    private static final int MAX_FRAMES = 12;

    private AuditRagQueryPlanner() {
    }

    /** 从调用链上下文构造检索查询；上下文缺锚点字段时返回 null（调用方回退旧切片行为）。 */
    public static String buildQuery(CallChainAuditContext chain) {
        if (chain == null) {
            return null;
        }
        Set<String> anchors = new LinkedHashSet<String>();
        addIfPresent(anchors, chain.getType());
        addIfPresent(anchors, chain.getSlink());
        List<CallChainFrame> frames = collectFrames(chain);
        int frameCount = 0;
        for (CallChainFrame frame : frames) {
            if (frame == null || frameCount >= MAX_FRAMES) {
                break;
            }
            boolean added = false;
            if (addIfPresent(anchors, frame.getClassName())) {
                added = true;
            }
            if (addIfPresent(anchors, frame.getMethodName())) {
                added = true;
            }
            if (added) {
                frameCount++;
            }
        }
        for (CallChainFrame frame : frames) {
            if (frame == null || frame.getFile() == null) {
                continue;
            }
            addIfPresent(anchors, basename(frame.getFile()));
        }
        if (anchors.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (String anchor : anchors) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append(anchor);
            if (sb.length() >= MAX_QUERY_CHARS) {
                break;
            }
        }
        return sb.toString();
    }

    /** 调用链已包含的文件路径集（归一化）：RAG 命中按此排除。 */
    public static Set<String> excludePaths(CallChainAuditContext chain) {
        Set<String> paths = new LinkedHashSet<String>();
        if (chain == null) {
            return paths;
        }
        for (CallChainFrame frame : collectFrames(chain)) {
            if (frame != null && frame.getFile() != null) {
                String normalized = normalizePath(frame.getFile());
                if (!normalized.isEmpty()) {
                    paths.add(normalized);
                }
            }
        }
        return paths;
    }

    /** 判定 RAG 命中路径是否命中排除集（全等或目录后缀一致，容忍前缀口径差异）。 */
    public static boolean isExcluded(String hitPath, Set<String> excludePaths) {
        if (hitPath == null || excludePaths == null || excludePaths.isEmpty()) {
            return false;
        }
        String hit = normalizePath(hitPath);
        for (String excluded : excludePaths) {
            if (hit.equals(excluded) || hit.endsWith("/" + excluded) || excluded.endsWith("/" + hit)) {
                return true;
            }
        }
        return false;
    }

    private static List<CallChainFrame> collectFrames(CallChainAuditContext chain) {
        List<CallChainFrame> all = new ArrayList<CallChainFrame>();
        if (chain.getChainFrames() != null) {
            all.addAll(chain.getChainFrames());
        }
        if (chain.getRelatedFrames() != null) {
            all.addAll(chain.getRelatedFrames());
        }
        if (chain.getFrames() != null) {
            all.addAll(chain.getFrames());
        }
        return all;
    }

    private static boolean addIfPresent(Set<String> anchors, String value) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        return anchors.add(trimmed);
    }

    private static String basename(String path) {
        // 只归一分隔符不转小写：锚点保留原大小写（检索侧分词自行小写），
        // 便于日志与测试直接对读
        String p = path.trim().replace('\\', '/');
        int slash = p.lastIndexOf('/');
        return slash < 0 ? p : p.substring(slash + 1);
    }

    private static String normalizePath(String path) {
        String p = path.trim().replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        return p.toLowerCase(Locale.ROOT);
    }

    /** 供单测断言锚点帧收集顺序。 */
    static List<String> anchorDebugList(CallChainAuditContext chain) {
        return Arrays.asList(buildQuery(chain).split(" "));
    }
}
