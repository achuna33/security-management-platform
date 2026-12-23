package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.entity.CodeStoreMethodBlock;
import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 双补码链路唯一取码源(docs/supplement-code-store-design.md §6,v2.1)。
 *
 * <p>分支语义(对拍等价优先):
 * <ol>
 *   <li>开关关 / 白名单外 / projectId 或会话缺失 / 导入状态非 READY → {@link CallChainCodeExtractor}(现状路径)</li>
 *   <li>索引命中且单一文件 → blob 回填正文;blob miss → 归档兜底 + blob_error 计数</li>
 *   <li>索引命中但跨多文件(语料级歧义)→ 归档兜底 + ambiguous 计数——归档按类 FQN/包目录
 *       次序解析,对拍要求与现状一致,不在 store 侧猜行</li>
 *   <li>索引未命中 → 归档兜底 + miss 计数</li>
 * </ol>
 *
 * <p>候选键:Java = {@link CallChainSignatureUtils#allLookupKeys}(与导入侧 indexKeysForMethod
 * 同源);Go = {@link SignatureKeys#goLookupKeys}(与 goIndexKeys 镜像);C# = csharpLookupKeys;
 * PHP / Python = {@link SignatureKeys#phpLookupKeys} / {@link SignatureKeys#pythonLookupKeys}
 * (脚本语言此前没有键族,帧签名落到 Java 键上必然查不中——内容库对它们等于没开)。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SupplementSourceRouter {

    public com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle loadMethodEvidence(Long projectId,
            ProjectArchiveSession session, com.codeaudit.code_audit_backend.audit.ai.CallChainFrame frame) {
        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle verified = callChainCodeExtractor.loadMethodEvidence(session, frame);
        if (verified != null && "FOUND".equals(verified.getResolution())) return verified;
        String block = loadMethodBlock(projectId, session, frame.getLogicalSignature(), frame.getClassName());
        if ((block == null || block.isEmpty()) && frame.getNormalizedSignature() != null) {
            block = loadMethodBlock(projectId, session, frame.getNormalizedSignature(), frame.getClassName());
        }
        return com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.unverifiedContent(
                session == null ? null : session.getFileUuid(), frame.getFile(), block);
    }

    private final CodeStoreMethodBlockRepository methodBlockRepository;
    private final CodeStoreSourceFileRepository sourceFileRepository;
    private final CodeStoreImportStateRepository importStateRepository;
    private final ContentBlobStoreFactory blobStoreFactory;
    private final CallChainCodeExtractor callChainCodeExtractor;
    private final CodeStoreRedisCache redisCache;
    private final ObjectProvider<io.micrometer.core.instrument.MeterRegistry> meterRegistryProvider;

    @Value("${ai.audit.code-store-enabled:false}")
    private boolean enabled;

    /** 逗号分隔 projectId 白名单;空 = 总开关开时全放行。 */
    @Value("${ai.audit.code-store-project-ids:}")
    private String projectIdsRaw;

    private final AtomicLong hits = new AtomicLong();
    private final AtomicLong misses = new AtomicLong();
    private final AtomicLong ambiguous = new AtomicLong();
    private final AtomicLong blobErrors = new AtomicLong();
    private final AtomicLong notReady = new AtomicLong();
    private final AtomicLong lookups = new AtomicLong();
    private final ConcurrentHashMap<String, Object> micrometerCounters = new ConcurrentHashMap<>();

    /**
     * 方法块取码:两条链路(loadFullMethodBlock 调用点)统一经此;未启用时行为与直接调
     * extractor 完全一致。
     */
    public String loadMethodBlock(Long projectId, ProjectArchiveSession session, String signature) {
        return loadMethodBlock(projectId, session, signature, null);
    }

    /**
     * 带 owner 提示的方法块取码(§6.6 LookupHints 消歧的主维度):
     * 语料级歧义(同哈希多文件)时先用 owner_name 消歧,仍歧义才走归档兜底。
     * ownerHint 通常传 frame.getClassName()(Java);Go 帧 className 为空,传 null。
     */
    public String loadMethodBlock(Long projectId, ProjectArchiveSession session, String signature,
                                  String ownerHint) {
        if (signature == null || signature.isEmpty()) {
            return null;
        }
        if (!storeUsable(projectId, session)) {
            return callChainCodeExtractor.loadFullMethodBlock(session, signature);
        }
        lookups.incrementAndGet();
        // @L 行号提示(§6.2.1 阶段四增强):先剥出行号,候选键生成沿用 goLookupKeys 的剥离逻辑
        Integer lineHint = null;
        String stripped = signature;
        java.util.regex.Matcher lineMatcher = LINE_SUFFIX.matcher(signature);
        if (lineMatcher.find()) {
            try {
                lineHint = Integer.valueOf(lineMatcher.group(1));
                stripped = signature.substring(0, lineMatcher.start()).trim();
            } catch (NumberFormatException ignored) {
                // 非法行号按无行号处理
            }
        }
        // 脚本语言(PHP / Python)的帧签名可带 #行号 段(php:file#method#12):同样用作行号过滤。
        // 行段留在签名里交给各自的 lookupKeys 解析(行键在前、无行键兜底),这里只取数值
        boolean scriptFamily = SignatureKeys.isScriptFamily(signature);
        if (lineHint == null && scriptFamily) {
            java.util.regex.Matcher hashLine = HASH_LINE_SUFFIX.matcher(signature);
            if (hashLine.find()) {
                lineHint = Integer.valueOf(hashLine.group(1));
            }
        }
        List<CodeStoreMethodBlock> rows = queryRows(projectId, session.getFileUuid(), stripped.isEmpty() ? signature : stripped);
        if (rows.isEmpty()) {
            misses.incrementAndGet();
            bump("code_store_misses_total");
            return archiveFallback(session, signature);
        }
        // @L 行号过滤:命中声明行区间的行优先(对齐归档 targetLine 消歧次序)
        if (rows.size() > 1 && lineHint != null) {
            List<CodeStoreMethodBlock> byLine = new ArrayList<>();
            for (CodeStoreMethodBlock row : rows) {
                if (row.getStartLine() != null && row.getEndLine() != null
                        && lineHint >= row.getStartLine() && lineHint <= row.getEndLine()) {
                    byLine.add(row);
                }
            }
            if (!byLine.isEmpty()) {
                rows = byLine;
            }
        }
        // 语料级歧义:同哈希命中多个不同文件 → owner 消歧(§6.6);仍歧义 → 归档按既有次序(对拍等价)
        Set<Long> fileIds = distinctFileIds(rows);
        if (fileIds.size() > 1 && ownerHint != null && !ownerHint.trim().isEmpty()) {
            List<CodeStoreMethodBlock> byOwner = new ArrayList<>();
            for (CodeStoreMethodBlock row : rows) {
                if (ownerMatches(ownerHint.trim(), row.getOwnerName())) {
                    byOwner.add(row);
                }
            }
            if (!byOwner.isEmpty() && distinctFileIds(byOwner).size() == 1) {
                rows = byOwner;
                fileIds = distinctFileIds(rows);
            }
        }
        if (fileIds.size() > 1) {
            ambiguous.incrementAndGet();
            bump("code_store_ambiguous_total");
            log.debug("语料级歧义走归档兜底 projectId={} sig={} files={}", projectId, signature, fileIds.size());
            return archiveFallback(session, signature);
        }
        if (scriptFamily) {
            // 带行号但没有任何命中的块范围含该行（行号是调用点 / 文件级代码，归档那边会退窗口取码）：
            // store 侧没有对应能力，不猜——走归档
            if (lineHint != null && !anyBlockContainsLine(rows, lineHint)) {
                ambiguous.incrementAndGet();
                bump("code_store_ambiguous_total");
                return archiveFallback(session, signature);
            }
            // 同一文件内的多个同名声明(一个文件里多个类的同名方法):精确的 canonical 行优先;仍有多种正文
            // 时不猜——归档按它自己的次序取(对拍等价),也不在 store 侧随便挑一个类的方法
            List<CodeStoreMethodBlock> canonical = new ArrayList<>();
            for (CodeStoreMethodBlock row : rows) {
                if (CodeStoreMethodBlock.KIND_CANONICAL.equals(row.getSignatureKind())) {
                    canonical.add(row);
                }
            }
            if (!canonical.isEmpty()) {
                rows = canonical;
            }
            if (distinctContentKeys(rows) > 1) {
                ambiguous.incrementAndGet();
                bump("code_store_ambiguous_total");
                log.debug("脚本语言同名声明歧义走归档兜底 projectId={} sig={}", projectId, signature);
                return archiveFallback(session, signature);
            }
        }
        CodeStoreMethodBlock hit = pickRow(rows);
        String contentKey = hit.getContentKey();
        String content = redisCache != null ? redisCache.get(projectId, session.getFileUuid(), contentKey) : null;
        if (content == null) {
            content = blobStoreFactory.active().getText(projectId, contentKey);
            if (content == null || content.isEmpty()) {
                blobErrors.incrementAndGet();
                bump("code_store_blob_error_total");
                log.warn("blob 正文缺失,回退归档 projectId={} contentKey={}", projectId, contentKey);
                return archiveFallback(session, signature);
            }
            if (redisCache != null) {
                redisCache.put(projectId, session.getFileUuid(), contentKey, content);
            }
        }
        hits.incrementAndGet();
        bump("code_store_hits_total");
        return content;
    }

    private static final java.util.regex.Pattern LINE_SUFFIX = java.util.regex.Pattern.compile("@L(\\d+)$");

    /** 脚本语言帧签名的行号段:php:file#method#12。 */
    private static final java.util.regex.Pattern HASH_LINE_SUFFIX = java.util.regex.Pattern.compile("#(\\d{1,9})$");

    private static Set<Long> distinctFileIds(List<CodeStoreMethodBlock> rows) {
        Set<Long> fileIds = new LinkedHashSet<>();
        for (CodeStoreMethodBlock row : rows) {
            if (row.getFileId() != null) {
                fileIds.add(row.getFileId());
            }
        }
        return fileIds;
    }

    /** 命中行里不同正文(content_key)的个数;同一声明的 canonical / variant 行共享同一个键。 */
    private static int distinctContentKeys(List<CodeStoreMethodBlock> rows) {
        Set<String> keys = new LinkedHashSet<>();
        for (CodeStoreMethodBlock row : rows) {
            keys.add(row.getContentKey() == null ? "" : row.getContentKey());
        }
        return keys.size();
    }

    private static boolean anyBlockContainsLine(List<CodeStoreMethodBlock> rows, int line) {
        for (CodeStoreMethodBlock row : rows) {
            if (row.getStartLine() != null && row.getEndLine() != null
                    && line >= row.getStartLine() && line <= row.getEndLine()) {
                return true;
            }
        }
        return false;
    }

    /** owner 匹配:FQN 相等,或点边界上的后缀相等(简单类名/包尾段提示)。 */
    private static boolean ownerMatches(String hint, String owner) {
        if (owner == null || owner.isEmpty()) {
            return false;
        }
        return owner.equals(hint)
                || owner.endsWith("." + hint)
                || hint.endsWith("." + owner);
    }

    /**
     * 文件级资源取码(XML/Go 源文件等文本条目,docs §6.2.1 能力矩阵):
     * store 按 source_file 精确路径命中 → blob 回填;未启用/未命中/路径非精确(包目录聚合、
     * FQN 反查、class 反编译)返回 null,由调用方走归档 loadXxxResource(对拍等价:精确路径
     * 命中时两路内容同源,其余形态一律归档)。
     */
    public String loadFileText(Long projectId, ProjectArchiveSession session, String pathHint) {
        if (pathHint == null || pathHint.trim().isEmpty()) {
            return null;
        }
        if (!storeUsable(projectId, session)) {
            return null;
        }
        String normalized = normalizeEntryPath(pathHint.trim());
        if (normalized.isEmpty()) {
            return null;
        }
        try {
            CodeStoreSourceFile row = sourceFileRepository
                    .findByProjectIdAndFileUuidAndPath(projectId, session.getFileUuid(), normalized)
                    .orElse(null);
            if (row == null || row.getContentKey() == null || row.getContentKey().isEmpty()) {
                return null;
            }
            String content = blobStoreFactory.active().getText(projectId, row.getContentKey());
            if (content == null || content.isEmpty()) {
                blobErrors.incrementAndGet();
                bump("code_store_blob_error_total");
                return null;
            }
            hits.incrementAndGet();
            bump("code_store_hits_total");
            return content;
        } catch (Exception e) {
            log.warn("内容库文件查询失败,回退归档 projectId={} path={}: {}",
                    projectId, normalized, e.getMessage());
            return null;
        }
    }

    /** 与 ArchiveEntryUtils.normalizeEntryPath 同语义的路径归一(去 ./ 与首尾斜杠)。 */
    private static String normalizeEntryPath(String path) {
        String p = path.replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p.trim();
    }

    /** 观测快照(status API / 对拍报告用)。 */
    public CodeStoreCounters counters() {
        return new CodeStoreCounters(lookups.get(), hits.get(), misses.get(),
                ambiguous.get(), blobErrors.get(), notReady.get());
    }

    public static final class CodeStoreCounters {
        public final long lookups;
        public final long hits;
        public final long misses;
        public final long ambiguous;
        public final long blobErrors;
        public final long notReady;

        CodeStoreCounters(long lookups, long hits, long misses,
                          long ambiguous, long blobErrors, long notReady) {
            this.lookups = lookups;
            this.hits = hits;
            this.misses = misses;
            this.ambiguous = ambiguous;
            this.blobErrors = blobErrors;
            this.notReady = notReady;
        }
    }

    private boolean storeUsable(Long projectId, ProjectArchiveSession session) {
        if (!enabled || projectId == null || session == null || !session.isZipReady()) {
            return false;
        }
        Set<Long> whitelist = parseWhitelist();
        if (!whitelist.isEmpty() && !whitelist.contains(projectId)) {
            return false;
        }
        CodeStoreImportState state = importStateRepository.findById(projectId).orElse(null);
        boolean ready = state != null
                && CodeStoreImportState.STATUS_READY.equals(state.getStatus())
                && session.getFileUuid() != null
                && session.getFileUuid().equals(state.getFileUuid());
        if (!ready) {
            notReady.incrementAndGet();
        }
        return ready;
    }

    private List<CodeStoreMethodBlock> queryRows(Long projectId, String fileUuid, String signature) {
        List<String> candidates;
        if (signature.startsWith("go:")) {
            candidates = SignatureKeys.goLookupKeys(signature);
        } else if (signature.startsWith("csharp:")) {
            // 2026-11-14 sitecms 车次：C# 帧签名（csharp:<路径>#<Type>.<Method>）键族派发
            candidates = SignatureKeys.csharpLookupKeys(signature);
        } else if (signature.startsWith("php:") || SignatureKeys.isUnprefixedScriptPath(signature, ".php")) {
            // PHP 帧签名（php:<路径>#<方法>[#<行>] / php:<路径>#<类>::<方法>）：此前落到 Java 键上必然查不中
            candidates = SignatureKeys.phpLookupKeys(signature);
        } else if (signature.startsWith("python:") || SignatureKeys.isUnprefixedScriptPath(signature, ".py")) {
            candidates = SignatureKeys.pythonLookupKeys(signature);
        } else {
            candidates = new ArrayList<>(CallChainSignatureUtils.allLookupKeys(signature));
            // C# 裸形态（Type.Method / 裸 Method）与 Java 无前缀可辨——追加 csharp 裸键候选
            //（哈希查表廉价；同名歧义由 @L 行号/owner 消歧链路兜住）
            candidates.addAll(SignatureKeys.csharpLookupKeys(signature));
        }
        if (candidates.isEmpty()) {
            return new ArrayList<>();
        }
        List<String> hashes = new ArrayList<>();
        for (String key : candidates) {
            if (key != null && !key.isEmpty()) {
                hashes.add(SignatureKeys.sha256Hex(key));
            }
        }
        if (hashes.isEmpty()) {
            return new ArrayList<>();
        }
        try {
            return methodBlockRepository.findByProjectIdAndFileUuidAndSignatureHashIn(
                    projectId, fileUuid, hashes);
        } catch (Exception e) {
            log.warn("内容库索引查询失败,回退归档 projectId={}: {}", projectId, e.getMessage());
            return new ArrayList<>();
        }
    }

    private static CodeStoreMethodBlock pickRow(List<CodeStoreMethodBlock> rows) {
        for (CodeStoreMethodBlock row : rows) {
            if (CodeStoreMethodBlock.KIND_CANONICAL.equals(row.getSignatureKind())) {
                return row;
            }
        }
        return rows.get(0);
    }

    private String archiveFallback(ProjectArchiveSession session, String signature) {
        return callChainCodeExtractor.loadFullMethodBlock(session, signature);
    }

    private Set<Long> parseWhitelist() {
        Set<Long> ids = new LinkedHashSet<>();
        if (projectIdsRaw == null || projectIdsRaw.trim().isEmpty()) {
            return ids;
        }
        for (String part : projectIdsRaw.split(",")) {
            try {
                ids.add(Long.parseLong(part.trim()));
            } catch (NumberFormatException ignored) {
                // 跳过非法 token
            }
        }
        return ids;
    }

    private void bump(String name) {
        Object registry = meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null;
        if (registry == null) {
            return;
        }
        Object counter = micrometerCounters.computeIfAbsent(name, k ->
                ((io.micrometer.core.instrument.MeterRegistry) registry).counter(k));
        ((io.micrometer.core.instrument.Counter) counter).increment();
    }
}
