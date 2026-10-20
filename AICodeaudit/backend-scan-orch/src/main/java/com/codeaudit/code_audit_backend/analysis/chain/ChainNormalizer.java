package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.model.BackEdgeRecord;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * 链身份归一化器——全族唯一实现点（S1/INV-7）。
 * <p>
 * SAST 节点序列、图枚举路径、LLM 结构化输出在进入比较/合并/落库前都必须先过本类；
 * 任何来源差异（参数书写、泛型、可变参数、路径分隔符与大小写、行号、环）不得改变 chainId。
 * <ul>
 *   <li>canonical method key 优先级（TODO-153/PR-A）：{@code identityKey}（引擎原生稳定键，
 *       原样直通）→ {@code file#method(参数短名列表)} → file 缺失时以引擎 logicalId
 *       原样直通（引擎 codec 约定：logicalId 本身已是稳定身份）；</li>
 *   <li>参数归一：泛型擦除、可变参数折叠为数组、去包名前缀取短名，同签名内短名冲突时回退全限定；</li>
 *   <li>路径归一：自环剔除、重复节点折叠为回边（A→B→C→B→D → A→B→C→D + backEdge(C→B)）；</li>
 *   <li>chainId = SHA-256(sinkRef ‖ 逐边归一化键)，不含行号（行号漂移只刷新证据不换身份）；</li>
 *   <li>等价类键 = SHA-256(入口族 + 排序后 sanitizer 集 + sinkRef)，sanitizer 缺失置 UNKNOWN
 *       （宁多类不漏类，见 S1 方案 §7）。</li>
 * </ul>
 * 实现约束：backend-scan-orch 仅 JDK 8，禁止 Java 9+ API。
 */
public final class ChainNormalizer {

    private static final char KEY_SEPARATOR = '#';
    private static final String UNKNOWN_DIMENSION = "UNKNOWN";

    private ChainNormalizer() {
    }

    /**
     * 归一化后的路径：节点键序列 + 环折叠留痕。
     * edges 为归一化后的节点序列（相邻节点构成边），backEdges 记录被折叠的回边。
     */
    public static final class NormalizedPath {
        private final List<String> nodeKeys;
        private final List<BackEdgeRecord> backEdges;

        private NormalizedPath(List<String> nodeKeys, List<BackEdgeRecord> backEdges) {
            this.nodeKeys = Collections.unmodifiableList(nodeKeys);
            this.backEdges = Collections.unmodifiableList(backEdges);
        }

        public List<String> getNodeKeys() {
            return nodeKeys;
        }

        public List<BackEdgeRecord> getBackEdges() {
            return backEdges;
        }
    }

    /** 方法身份键：identityKey 直通 → file#method(params) → logicalId 直通（method 字段）。 */
    public static String canonicalMethodKey(MethodRef ref) {
        if (ref == null || isBlank(ref.getMethod())) {
            throw new IllegalArgumentException("method ref must carry a non-blank method");
        }
        // TODO-153/PR-A：引擎原生稳定键优先——原样直通（不做大小写/分隔符归一，保持引擎原样）；
        // 空/空白回退既有 file#method / logicalId 直通逻辑
        String identityKey = ref.getIdentityKey();
        if (!isBlank(identityKey)) {
            return identityKey.trim();
        }
        String method = ref.getMethod().trim();
        if (isBlank(ref.getFile())) {
            return method;
        }
        String file = normalizeFile(ref.getFile());
        String params = canonicalParams(ref.getParamTypes());
        if (params.isEmpty()) {
            return file + KEY_SEPARATOR + method;
        }
        return file + KEY_SEPARATOR + method + "(" + params + ")";
    }

    /** 路径归一：自环剔除、环折叠。输入为节点序列，输出归一化键序列与回边留痕。 */
    public static NormalizedPath normalizePath(List<MethodRef> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return new NormalizedPath(Collections.<String>emptyList(),
                    Collections.<BackEdgeRecord>emptyList());
        }
        Traversal traversal = traverse(nodes);
        List<String> keys = new ArrayList<String>(traversal.kept.size());
        for (MethodRef kept : traversal.kept) {
            keys.add(canonicalMethodKey(kept));
        }
        return new NormalizedPath(keys, traversal.backEdges);
    }

    /**
     * 路径归一（保留 MethodRef 形态）：返回折叠后的节点序列（自环剔除、环折叠），
     * 供适配器从归一化序列构建边——AuditChain.edges 契约要求边序列已归一化。
     */
    public static List<MethodRef> normalizeNodes(List<MethodRef> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return Collections.emptyList();
        }
        return traverse(nodes).kept;
    }

    private static final class Traversal {
        final List<MethodRef> kept = new ArrayList<MethodRef>();
        final List<BackEdgeRecord> backEdges = new ArrayList<BackEdgeRecord>();
    }

    private static Traversal traverse(List<MethodRef> nodes) {
        Traversal result = new Traversal();
        Set<String> seen = new LinkedHashSet<String>();
        for (MethodRef node : nodes) {
            String key = canonicalMethodKey(node);
            if (!result.kept.isEmpty()
                    && key.equals(canonicalMethodKey(result.kept.get(result.kept.size() - 1)))) {
                continue; // 自环
            }
            if (seen.contains(key)) {
                result.backEdges.add(BackEdgeRecord.builder()
                        .fromKey(canonicalMethodKey(result.kept.get(result.kept.size() - 1)))
                        .toKey(key)
                        .foldedAtIndex(result.kept.size())
                        .build());
                continue; // 环：折叠为回边
            }
            result.kept.add(node);
            seen.add(key);
        }
        return result;
    }

    /**
     * 链身份：SHA-256(sinkRef ‖ 逐边键)。内部先做路径归一（幂等，重复归一无副作用）。
     * 边键只含 from→to，不含边类型（类型是注解不是身份）。行号不参与。
     */
    public static String chainId(MethodRef sink, List<MethodRef> nodes) {
        if (sink == null) {
            throw new IllegalArgumentException("sink must not be null");
        }
        NormalizedPath path = normalizePath(nodes);
        StringBuilder sb = new StringBuilder();
        sb.append(canonicalMethodKey(sink));
        for (String key : path.getNodeKeys()) {
            sb.append('\n').append(key);
        }
        return sha256Hex(sb.toString());
    }

    /** 等价类键：hash(入口族 + 排序 sanitizer 集 + sinkRef)。sanitizerIds 为 null/空时置 UNKNOWN。 */
    public static String equivalenceClassKey(EntryPoint entry, List<String> sanitizerIds, MethodRef sink) {
        if (sink == null) {
            throw new IllegalArgumentException("sink must not be null");
        }
        StringBuilder sb = new StringBuilder();
        sb.append(entryFamily(entry));
        sb.append('|');
        if (sanitizerIds == null || sanitizerIds.isEmpty()) {
            sb.append(UNKNOWN_DIMENSION);
        } else {
            List<String> sorted = new ArrayList<String>(sanitizerIds);
            Collections.sort(sorted, String.CASE_INSENSITIVE_ORDER);
            for (int i = 0; i < sorted.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(sorted.get(i).trim().toLowerCase(Locale.ROOT));
            }
        }
        sb.append('|');
        sb.append(canonicalMethodKey(sink));
        return sha256Hex(sb.toString());
    }

    /** 入口族：类型 + 引用首段（/api/user/{id} → /api），供等价类折叠做曝光面归类。 */
    public static String entryFamily(EntryPoint entry) {
        if (entry == null || entry.getType() == null) {
            return UNKNOWN_DIMENSION + ":" + UNKNOWN_DIMENSION;
        }
        String type = entry.getType().name();
        if (entry.getType() == EntryPointType.INTERNAL || entry.getType() == EntryPointType.UNKNOWN) {
            return type + ":" + UNKNOWN_DIMENSION;
        }
        String ref = entry.getRef() == null ? "" : entry.getRef().trim();
        if (ref.isEmpty()) {
            return type + ":" + UNKNOWN_DIMENSION;
        }
        int start = 0;
        while (start < ref.length() && ref.charAt(start) == '/') {
            start++;
        }
        int secondSlash = ref.indexOf('/', start);
        String firstSegment = secondSlash > start ? ref.substring(start, secondSlash) : ref.substring(start);
        return type + ":" + firstSegment.toLowerCase(Locale.ROOT);
    }

    // ------------------------------------------------------------------
    // 私有归一细节
    // ------------------------------------------------------------------

    private static String normalizeFile(String file) {
        String normalized = file.trim().replace('\\', '/');
        while (normalized.startsWith("./")) {
            normalized = normalized.substring(2);
        }
        // 大小写归一（Windows/大小写敏感文件系统差异，S1 方案 §4.2-1）
        return normalized.toLowerCase(Locale.ROOT);
    }

    private static String canonicalParams(List<String> paramTypes) {
        if (paramTypes == null) {
            return "";
        }
        List<String> raws = new ArrayList<String>();
        List<String> shorts = new ArrayList<String>();
        Map<String, Integer> shortCounts = new TreeMap<String, Integer>();
        for (String raw : paramTypes) {
            if (raw == null) {
                continue;
            }
            String erased = eraseType(raw.trim());
            if (erased.isEmpty()) {
                continue;
            }
            String shortName = shortName(erased);
            raws.add(erased);
            shorts.add(shortName);
            Integer count = shortCounts.get(shortName);
            shortCounts.put(shortName, count == null ? Integer.valueOf(1) : Integer.valueOf(count + 1));
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raws.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            // 同签名内短名冲突（com.a.Type 与 com.b.Type）时保留全限定（S1 方案 §4.2-1）
            if (shortCounts.get(shorts.get(i)).intValue() > 1) {
                sb.append(raws.get(i));
            } else {
                sb.append(shorts.get(i));
            }
        }
        return sb.toString();
    }

    /** 泛型擦除 + 可变参数折叠为数组 + 空白清理。 */
    private static String eraseType(String type) {
        String cleaned = type.replaceAll("\\s+", "");
        int genericStart = cleaned.indexOf('<');
        if (genericStart >= 0) {
            cleaned = cleaned.substring(0, genericStart);
        }
        if (cleaned.endsWith("...")) {
            cleaned = cleaned.substring(0, cleaned.length() - 3) + "[]";
        }
        return cleaned;
    }

    /** 短名：剥离包名前缀，保留数组后缀与内部类 $ 形态。 */
    private static String shortName(String erasedType) {
        String suffix = "";
        String base = erasedType;
        while (base.endsWith("[]")) {
            suffix += "[]";
            base = base.substring(0, base.length() - 2);
        }
        int lastDot = base.lastIndexOf('.');
        if (lastDot >= 0 && lastDot < base.length() - 1) {
            base = base.substring(lastDot + 1);
        }
        return base + suffix;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : hash) {
                String hex = Integer.toHexString((b & 0xFF) | 0x100).substring(1);
                sb.append(hex);
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
