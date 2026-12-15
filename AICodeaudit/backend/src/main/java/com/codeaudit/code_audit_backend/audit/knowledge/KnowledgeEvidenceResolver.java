package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 项目知识证据解析：把模型给出的证据 {@code file} 映射为制品内的真实条目，并给出内容指纹。
 *
 * <p>替换原「顶层 zip 条目名精确相等」闸门。原闸门对类全限定名、裸文件名、内嵌 jar 中的类一律拒绝，
 * 索引打不开时又直接放行；本类按下面的顺序解析，制品打不开时 {@link #isAvailable()} 为 false，
 * 由调用方按失败处理（不得放行）：</p>
 *
 * <ol>
 *   <li>规范化：去首尾空白、引号、反引号；去掉 {@code #方法名}、{@code #L12-L15}、{@code :12} 之类的后缀；反斜杠转正斜杠。</li>
 *   <li>与顶层制品条目精确相等 → VERIFIED。</li>
 *   <li>顶层条目以 {@code /<file>} 结尾且恰好 1 个 → VERIFIED；多于 1 个 → AMBIGUOUS。</li>
 *   <li>类全限定名形态 → 走类名定位（顶层条目与内嵌 jar / war 中的 .class，内部类回退外层类）；
 *       取到 → VERIFIED，取不到 → UNRESOLVED_CLASS。</li>
 *   <li>不含点的裸类名 → 类名索引（只覆盖顶层条目）：1 个 → VERIFIED；多于 1 个 → AMBIGUOUS；0 个 → UNRESOLVED_CLASS。</li>
 *   <li>其余 → UNRESOLVED。</li>
 * </ol>
 *
 * <p>生命周期：每次蒸馏 / 每次失效检查只开一个归档会话，用完关闭（{@link AutoCloseable}）。
 * 类名定位期间持有会话锁，会阻塞同一会话上的其他归档读取，因此不复用审计链路里的会话。
 * 内嵌归档的类查找没有索引，所以类全限定名在 {@link #resolveAll} 里合并成一次定位，同一轮内每个类名只查一次。</p>
 *
 * <p>行号只作展示，不参与校验：类文件来源的行号指向反编译文本，巡检引用的行号也有偏差。
 * 校验只看文件与指纹。指纹 = 条目原始字节前 512KB 的 SHA-256，与知识条目的 {@code file_hash} 同口径。</p>
 */
public class KnowledgeEvidenceResolver implements AutoCloseable {

    /** 处置码（写入事件 items[].disposition）。 */
    public static final String FILTER_EVIDENCE_UNRESOLVED = "FILTER_EVIDENCE_UNRESOLVED";
    public static final String FILTER_EVIDENCE_CLASS_NOT_FOUND = "FILTER_EVIDENCE_CLASS_NOT_FOUND";

    /** 多义时在原因里列出的候选上限。 */
    private static final int MAX_CANDIDATES = 5;
    /** 裸类名索引的命中上限（用于判断多义）。 */
    private static final int SIMPLE_NAME_MAX_HITS = 50;

    /** 证据 / ref 尾部的行号后缀：{@code :12}、{@code :12-15}、{@code L12}、{@code :30,65}。 */
    static final Pattern LINE_SUFFIX = Pattern.compile(
            ":[Ll]?\\d+(?:\\s*[-–~]\\s*[Ll]?\\d+)?(?:\\s*[,，]\\s*[Ll]?\\d+(?:\\s*[-–~]\\s*[Ll]?\\d+)?)*$");
    private static final Pattern TRAILING_NOTE = Pattern.compile("\\s*[(（][^()（）]*[)）]\\s*$");
    /** 不含点的裸类名（巡检行的写法，如 AdminMemberController；内部类保留 Outer$Inner 形态）。 */
    private static final Pattern SIMPLE_CLASS_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_$]*");
    /** 多义判断前剥掉的常见根目录（源码目录与编译输出目录里的同一个类不算重名）。 */
    private static final String[] CLASS_ROOT_PREFIXES = {
            "BOOT-INF/classes/", "WEB-INF/classes/", "target/classes/", "build/classes/java/main/",
            "src/main/java/", "src/test/java/", "out/production/"
    };

    public enum Status {
        VERIFIED,
        AMBIGUOUS,
        UNRESOLVED_CLASS,
        UNRESOLVED
    }

    private final ProjectArchiveSession session;
    private final boolean available;
    /** 顶层非目录条目的规范路径。 */
    private Set<String> entryNames;
    /** 顶层条目按 basename 归并（唯一后缀定位用）。 */
    private Map<String, List<String>> entriesByBaseName;
    /** 类全限定名 → 定位结果（含否定结果，同一轮内每个类名只查一次）。 */
    private final Map<String, ProjectArchiveSession.LocatedClass> classLocations = new HashMap<String, ProjectArchiveSession.LocatedClass>();
    /** 条目写法 → 指纹。 */
    private final Map<String, String> fingerprints = new HashMap<String, String>();
    /** 规范化后的证据 → 解析结果。 */
    private final Map<String, Resolution> resolutions = new HashMap<String, Resolution>();

    /**
     * 打开制品会话。{@code fileUuid} 可以不带扩展名（按归档会话的前缀匹配规则定位）。
     * 制品不存在或不是可读的归档时返回 {@link #isAvailable()} == false 的解析器。
     */
    public static KnowledgeEvidenceResolver open(String uploadFilePath, String fileUuid) {
        ProjectArchiveSession session = null;
        if (StringUtils.hasText(fileUuid)) {
            try {
                session = ProjectArchiveSession.open(uploadFilePath, fileUuid, null);
            } catch (Exception ignored) {
                // 打不开一律按不可用处理，由调用方记失败
            }
        }
        return new KnowledgeEvidenceResolver(session);
    }

    /** 测试缝：直接注入会话（解析器接管其关闭）。 */
    KnowledgeEvidenceResolver(ProjectArchiveSession session) {
        this.session = session;
        this.available = session != null && session.isZipReady();
    }

    /** 制品会话是否可用；false 时任何证据都不应被放行。 */
    public boolean isAvailable() {
        return available;
    }

    /** 解析单条证据。 */
    public Resolution resolve(String rawFile) {
        if (!available) {
            return Resolution.unresolved("", "制品不可用");
        }
        String normalized = normalizeRef(rawFile);
        Resolution cached = resolutions.get(normalized);
        if (cached != null) {
            return cached;
        }
        Resolution resolution = resolveNormalized(normalized);
        resolutions.put(normalized, resolution);
        return resolution;
    }

    /**
     * 解析一组事实的全部证据：路径形态立即定论，类全限定名形态合并成一次内嵌归档定位。
     * 返回列表与入参一一对应。
     */
    public List<FactEvidence> resolveAll(List<KnowledgeDistillAnswer.DistillFact> facts) {
        List<FactEvidence> result = new ArrayList<FactEvidence>();
        if (facts == null) {
            return result;
        }
        Set<String> classHints = new LinkedHashSet<String>();
        for (KnowledgeDistillAnswer.DistillFact fact : facts) {
            if (fact == null) {
                continue;
            }
            for (KnowledgeDistillAnswer.EvidenceRef ref : fact.getEvidence()) {
                if (ref == null) {
                    continue;
                }
                String normalized = normalizeRef(ref.getFile());
                if (!available || normalized.isEmpty() || resolutions.containsKey(normalized)
                        || classLocations.containsKey(normalized)) {
                    continue;
                }
                if (resolvesByPath(normalized) == null
                        && ProjectArchiveSession.looksLikeClassFqnHint(normalized)) {
                    classHints.add(ProjectArchiveSession.normalizeClassFqnHint(normalized));
                }
            }
        }
        if (!classHints.isEmpty()) {
            for (String hint : classHints) {
                classLocations.put(hint, null);
            }
            try {
                classLocations.putAll(session.locateClassSources(classHints));
            } catch (Exception e) {
                // 定位失败按未找到处理
            }
        }
        for (KnowledgeDistillAnswer.DistillFact fact : facts) {
            List<Resolution> evidences = new ArrayList<Resolution>();
            if (fact != null && fact.getEvidence() != null) {
                for (KnowledgeDistillAnswer.EvidenceRef ref : fact.getEvidence()) {
                    evidences.add(resolve(ref == null ? null : ref.getFile()));
                }
            }
            result.add(new FactEvidence(evidences));
        }
        return result;
    }

    /**
     * 重新定位一条知识行的证据（指纹失效判定用）。返回每条证据的定位结果；
     * 与蒸馏共用同一套解析顺序与指纹口径。
     */
    public List<Resolution> resolveEvidenceRefsJson(String evidenceRefsJson) {
        List<Resolution> result = new ArrayList<Resolution>();
        for (String file : KnowledgeContentGuard.evidenceFiles(evidenceRefsJson)) {
            result.add(resolve(file));
        }
        return result;
    }

    /** 重算某个条目写法（{@link Resolution#getSourceFile()}）在当前制品中的指纹；条目不存在返回 null。 */
    public String fingerprintOf(String sourceFile) {
        if (!available || !StringUtils.hasText(sourceFile)) {
            return null;
        }
        String cached = fingerprints.get(sourceFile);
        if (cached != null) {
            return cached;
        }
        String fingerprint = session.entryFingerprint(sourceFile);
        if (fingerprint != null) {
            fingerprints.put(sourceFile, fingerprint);
        }
        return fingerprint;
    }

    @Override
    public void close() {
        if (session != null) {
            try {
                session.close();
            } catch (Exception e) {
                // 关闭失败不影响已得到的解析结果
            }
        }
    }

    // ── 解析步骤 ──────────────────────────────────────────────

    private Resolution resolveNormalized(String file) {
        if (file.isEmpty()) {
            return Resolution.of(Status.UNRESOLVED, file, null, null, "证据文件为空");
        }
        Resolution byPath = resolvesByPath(file);
        if (byPath != null) {
            return byPath;
        }
        if (ProjectArchiveSession.looksLikeClassFqnHint(file)) {
            String hint = ProjectArchiveSession.normalizeClassFqnHint(file);
            ProjectArchiveSession.LocatedClass located = locateClass(hint);
            if (located != null) {
                return Resolution.of(Status.VERIFIED, file, located.getSourceFile(), located.getSha256(),
                        "类定位 → " + located.getSourceFile());
            }
            return Resolution.of(Status.UNRESOLVED_CLASS, file, null, null,
                    "类 " + hint + " 在顶层与内嵌归档中均未找到");
        }
        if (SIMPLE_CLASS_NAME.matcher(file).matches()) {
            List<String> distinct = distinctClassFiles(session.fuzzyFindClassSourceEntries(file, SIMPLE_NAME_MAX_HITS));
            if (distinct.size() == 1) {
                String entry = distinct.get(0);
                return Resolution.of(Status.VERIFIED, file, entry, fingerprintOf(entry), "类名索引 → " + entry);
            }
            if (distinct.size() > 1) {
                return Resolution.of(Status.AMBIGUOUS, file, null, null,
                        "裸类名多义：" + candidatesText(distinct));
            }
            return Resolution.of(Status.UNRESOLVED_CLASS, file, null, null, "裸类名 " + file + " 未找到");
        }
        return Resolution.of(Status.UNRESOLVED, file, null, null, "制品内无此条目");
    }

    /** 第 2、3 步：顶层精确或唯一后缀；不属于路径形态（或未命中）返回 null，由后续步骤处理。 */
    private Resolution resolvesByPath(String file) {
        if (!index().contains(file)) {
            List<String> hits = suffixHits(file);
            if (hits.size() == 1) {
                String entry = hits.get(0);
                return Resolution.of(Status.VERIFIED, file, entry, fingerprintOf(entry), "唯一后缀 → " + entry);
            }
            if (hits.size() > 1) {
                return Resolution.of(Status.AMBIGUOUS, file, null, null, "多义：" + candidatesText(hits));
            }
            return null;
        }
        return Resolution.of(Status.VERIFIED, file, file, fingerprintOf(file), "顶层精确");
    }

    private ProjectArchiveSession.LocatedClass locateClass(String hint) {
        if (!classLocations.containsKey(hint)) {
            ProjectArchiveSession.LocatedClass located = null;
            try {
                located = session.locateClassSource(hint);
            } catch (Exception e) {
                // 定位失败按未找到处理
            }
            classLocations.put(hint, located);
        }
        return classLocations.get(hint);
    }

    private Set<String> index() {
        if (entryNames == null) {
            Map<String, List<String>> byBaseName = new HashMap<String, List<String>>();
            Set<String> names = new HashSet<String>();
            if (available) {
                for (ProjectArchiveSession.EntrySummary entry : session.listEntrySummaries()) {
                    if (entry == null || entry.isDirectory()) {
                        continue;
                    }
                    String name = entry.getName();
                    names.add(name);
                    int slash = name.lastIndexOf('/');
                    String baseName = slash >= 0 ? name.substring(slash + 1) : name;
                    List<String> bucket = byBaseName.get(baseName);
                    if (bucket == null) {
                        bucket = new ArrayList<String>(2);
                        byBaseName.put(baseName, bucket);
                    }
                    bucket.add(name);
                }
            }
            entriesByBaseName = byBaseName;
            entryNames = names;
        }
        return entryNames;
    }

    private List<String> suffixHits(String file) {
        index();
        if (entriesByBaseName == null) {
            return new ArrayList<String>();
        }
        int slash = file.lastIndexOf('/');
        List<String> bucket = entriesByBaseName.get(slash >= 0 ? file.substring(slash + 1) : file);
        List<String> hits = new ArrayList<String>();
        if (bucket == null) {
            return hits;
        }
        String suffix = "/" + file;
        for (String name : bucket) {
            if (name.endsWith(suffix)) {
                hits.add(name);
            }
        }
        return hits;
    }

    /** 同一个类的 .java 与 .class、不同根目录下的同一包路径，归并成一个候选。 */
    private static List<String> distinctClassFiles(List<String> hits) {
        Map<String, String> distinct = new LinkedHashMap<String, String>();
        for (String hit : hits) {
            int slash = hit.lastIndexOf('/');
            String directory = slash >= 0 ? hit.substring(0, slash + 1) : "";
            String key = (stripClassRoot(directory) + "/" + baseNameWithoutExtension(hit)).replace("//", "/");
            if (!distinct.containsKey(key)) {
                distinct.put(key, hit);
            }
        }
        return new ArrayList<String>(distinct.values());
    }

    private static String stripClassRoot(String directory) {
        for (String root : CLASS_ROOT_PREFIXES) {
            int at = directory.indexOf(root);
            if (at >= 0) {
                return directory.substring(at + root.length());
            }
        }
        return directory;
    }

    private static String baseNameWithoutExtension(String path) {
        String base = path.substring(path.lastIndexOf('/') + 1);
        int dot = base.lastIndexOf('.');
        return dot > 0 ? base.substring(0, dot) : base;
    }

    static String normalizeRef(String rawFile) {
        if (rawFile == null) {
            return "";
        }
        String file = rawFile.trim();
        file = stripEdges(file);
        int hash = file.indexOf('#');
        if (hash >= 0) {
            file = file.substring(0, hash);
        }
        file = LINE_SUFFIX.matcher(file).replaceFirst("");
        file = TRAILING_NOTE.matcher(file).replaceFirst("");
        file = file.replace('\\', '/');
        while (file.startsWith("./")) {
            file = file.substring(2);
        }
        return stripEdges(file);
    }

    /** 去掉首尾的引号、反引号、星号、尖括号与空白。 */
    private static String stripEdges(String text) {
        String result = text;
        boolean changed = true;
        while (changed && !result.isEmpty()) {
            changed = false;
            result = result.trim();
            while (!result.isEmpty() && isEdgeChar(result.charAt(0))) {
                result = result.substring(1);
                changed = true;
            }
            while (!result.isEmpty() && isEdgeChar(result.charAt(result.length() - 1))) {
                result = result.substring(0, result.length() - 1);
                changed = true;
            }
        }
        return result.trim();
    }

    private static boolean isEdgeChar(char ch) {
        return ch == '"' || ch == '\'' || ch == '`' || ch == '*' || ch == '<' || ch == '>'
                || ch == '「' || ch == '」' || ch == '『' || ch == '』' || ch == '[' || ch == ']'
                || ch == '，' || ch == '。' || ch == '；' || ch == ';' || ch == ',';
    }

    private static String candidatesText(List<String> candidates) {
        StringBuilder sb = new StringBuilder();
        int shown = 0;
        for (String candidate : candidates) {
            if (shown >= MAX_CANDIDATES) {
                break;
            }
            if (shown > 0) {
                sb.append("、");
            }
            sb.append(candidate);
            shown++;
        }
        if (candidates.size() > MAX_CANDIDATES) {
            sb.append("（共 ").append(candidates.size()).append(" 个）");
        }
        return sb.toString();
    }

    // ── 结果载体 ──────────────────────────────────────────────

    /** 单条证据的解析结果。 */
    public static final class Resolution {
        private final Status status;
        private final String ref;
        private final String sourceFile;
        private final String sha256;
        private final String detail;

        private Resolution(Status status, String ref, String sourceFile, String sha256, String detail) {
            this.status = status;
            this.ref = ref;
            this.sourceFile = sourceFile;
            this.sha256 = sha256;
            this.detail = detail;
        }

        static Resolution of(Status status, String ref, String sourceFile, String sha256, String detail) {
            return new Resolution(status, ref, sourceFile, sha256, detail);
        }

        static Resolution unresolved(String ref, String detail) {
            return new Resolution(Status.UNRESOLVED, ref, null, null, detail);
        }

        public Status getStatus() {
            return status;
        }

        /** 规范化后的证据标识。 */
        public String getRef() {
            return ref;
        }

        /** 可重定位的条目写法：顶层相对路径，或 {@code <归档相对路径>!<条目路径>}；未定位到时为 null。 */
        public String getSourceFile() {
            return sourceFile;
        }

        public String getSha256() {
            return sha256;
        }

        public String getDetail() {
            return detail;
        }
    }

    /** 一条事实的全部证据解析结果与事实级判定。 */
    public static final class FactEvidence {
        private final List<Resolution> evidences;

        FactEvidence(List<Resolution> evidences) {
            this.evidences = evidences;
        }

        public List<Resolution> getEvidences() {
            return evidences;
        }

        public int verifiedCount() {
            int count = 0;
            for (Resolution resolution : evidences) {
                if (resolution.getStatus() == Status.VERIFIED) {
                    count++;
                }
            }
            return count;
        }

        /** 至少一条证据可定位即通过（一期有意放宽：先保召回，事件里记「通过证据数 / 总证据数」）。 */
        public boolean isVerified() {
            return verifiedCount() > 0;
        }

        /** 首条可定位证据；没有时为 null。 */
        public Resolution firstVerified() {
            for (Resolution resolution : evidences) {
                if (resolution.getStatus() == Status.VERIFIED) {
                    return resolution;
                }
            }
            return null;
        }

        /** 不通过时的处置码：全部是类名找不到 → CLASS_NOT_FOUND，其余 → UNRESOLVED；通过时为 null。 */
        public String rejectionCode() {
            if (isVerified()) {
                return null;
            }
            boolean allClassNotFound = !evidences.isEmpty();
            for (Resolution resolution : evidences) {
                if (resolution.getStatus() != Status.UNRESOLVED_CLASS) {
                    allClassNotFound = false;
                    break;
                }
            }
            return allClassNotFound ? FILTER_EVIDENCE_CLASS_NOT_FOUND : FILTER_EVIDENCE_UNRESOLVED;
        }

        /** 事件明细用：「证据 1/3 可定位；…」。 */
        public String detail() {
            StringBuilder sb = new StringBuilder();
            sb.append("证据 ").append(verifiedCount()).append('/').append(evidences.size()).append(" 可定位");
            for (Resolution resolution : evidences) {
                sb.append('；').append(KnowledgeContentGuard.clip(resolution.getRef(), 60))
                        .append("→").append(resolution.getDetail());
            }
            return KnowledgeContentGuard.clip(sb.toString(), 300);
        }
    }
}
