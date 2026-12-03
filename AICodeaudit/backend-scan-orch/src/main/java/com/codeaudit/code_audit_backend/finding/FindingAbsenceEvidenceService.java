package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactManifestCacheService;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.scan.incremental.ScanScopeSnapshot;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * 修复证据分级（TODO-235）。「这次没报出」只是线索；两版之间与这条漏洞相关的代码有没有变化，
 * 才是区分「真修复」和「检测丢失」的依据。
 *
 * <ul>
 *   <li>SAST：比较落点文件在「上次报出的任务」与「本次任务」两份制品清单中的内容哈希。
 *   文件被删 = 强证据；文件变了 = 中；没变 = 弱（污点型漏洞的修复常在上游，所以不能判成检测丢失）。</li>
 *   <li>SCA：依赖包不在本次组件清单里 = 强证据；版本变了 = 中；版本没变 = 弱（更可能是情报变化）。</li>
 * </ul>
 * 取不到证据（清单缺失/过期、路径对不上、语言不在清单范围如 Python）一律按 {@link Evidence#UNKNOWN}，
 * 只进人工复核。证据只用于分级，任何失败都不影响扫描本身。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingAbsenceEvidenceService {

    private static final int STRONG_STRENGTH = 3;
    /** 这些后缀视为文件扩展名；其余含点且无路径分隔符的值按类名处理 */
    private static final java.util.Set<String> SOURCE_EXTENSIONS = new java.util.HashSet<String>(
            java.util.Arrays.asList("java", "class", "kt", "php", "go", "js", "mjs", "cjs", "ts", "tsx",
                    "jsx", "py", "rb", "cs", "c", "cc", "cpp", "h", "hpp", "jsp", "aspx", "vue"));

    private final ArtifactManifestCacheService artifactManifestCacheService;
    private final CallGraphParseService callGraphParseService;
    private final ProjectComponentRepository projectComponentRepository;
    private final ScanOptionsCodec scanOptionsCodec;
    private final FindingTaskPresenceService presenceService;
    private final AuditTaskRepository auditTaskRepository;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    public enum Evidence {
        UNKNOWN(0, "证据未知"),
        FILE_UNCHANGED(1, "落点文件未变"),
        FILE_MODIFIED(2, "落点文件已修改"),
        FILE_DELETED(3, "落点文件已删除"),
        PACKAGE_UNCHANGED(1, "组件版本未变"),
        PACKAGE_CHANGED(2, "组件版本已变"),
        PACKAGE_REMOVED(3, "依赖包已移除");

        private final int strength;
        private final String label;

        Evidence(int strength, String label) {
            this.strength = strength;
            this.label = label;
        }

        public int getStrength() {
            return strength;
        }

        public String getLabel() {
            return label;
        }

        /** 可直接确认修复的证据：落点文件已删除、依赖包已移除。 */
        public boolean isStrong() {
            return strength >= STRONG_STRENGTH;
        }

        public boolean isStrongerThan(Evidence other) {
            return other == null || strength > other.strength;
        }

        public static Evidence fromCode(String code) {
            if (!StringUtils.hasText(code)) {
                return UNKNOWN;
            }
            for (Evidence evidence : values()) {
                if (evidence.name().equals(code.trim())) {
                    return evidence;
                }
            }
            return UNKNOWN;
        }
    }

    /** 一次合并内的上下文：当前任务的制品清单、组件清单只加载一次，参考任务的清单按需缓存。 */
    public static final class Context {
        private final AuditTask currentTask;
        private Map<String, String> currentManifest;
        private boolean currentManifestLoaded;
        private Map<String, String> currentPackages;
        private boolean currentPackagesLoaded;
        private final Map<Long, Map<String, String>> referenceManifests = new HashMap<Long, Map<String, String>>();

        private Context(AuditTask currentTask) {
            this.currentTask = currentTask;
        }

        public AuditTask getCurrentTask() {
            return currentTask;
        }
    }

    public Context open(AuditTask currentTask) {
        return new Context(currentTask);
    }

    public Evidence grade(ProjectFinding finding, Context context) {
        if (finding == null || context == null || context.currentTask == null || context.currentTask.getId() == null) {
            return Evidence.UNKNOWN;
        }
        try {
            Map<String, Object> location = presenceService.readMap(finding.getLastSeenLocation());
            if ("sca".equalsIgnoreCase(FindingTaskPresenceService.text(location, "kind"))
                    || "sca".equalsIgnoreCase(finding.getKind())) {
                return gradeComponent(location, context);
            }
            return gradeCode(finding, location, context);
        } catch (Exception ex) {
            log.debug("Absence evidence unavailable findingId={}: {}", finding.getId(), ex.getMessage());
            return Evidence.UNKNOWN;
        }
    }

    private Evidence gradeComponent(Map<String, Object> location, Context context) {
        String packageName = FindingTaskPresenceService.text(location, "packageName");
        if (!StringUtils.hasText(packageName)) {
            return Evidence.UNKNOWN;
        }
        Map<String, String> packages = currentPackages(context);
        if (packages == null || packages.isEmpty()) {
            // 取不到（或没跑）本次组件清单：不能把「包不在」当作强证据
            return Evidence.UNKNOWN;
        }
        String ecosystem = lower(FindingTaskPresenceService.text(location, "ecosystem"));
        String version = packages.get(ecosystem + "|" + packageName.trim());
        if (version == null) {
            return Evidence.PACKAGE_REMOVED;
        }
        String referenceVersion = FindingTaskPresenceService.text(location, "version");
        return StringUtils.hasText(referenceVersion) && !referenceVersion.trim().equals(version)
                ? Evidence.PACKAGE_CHANGED
                : Evidence.PACKAGE_UNCHANGED;
    }

    private Evidence gradeCode(ProjectFinding finding, Map<String, Object> location, Context context) {
        String file = FindingTaskPresenceService.text(location, "file");
        Long referenceTaskId = finding.getLastSeenTaskId();
        if (!StringUtils.hasText(file) || referenceTaskId == null
                || referenceTaskId.equals(context.currentTask.getId())) {
            return Evidence.UNKNOWN;
        }
        Map<String, String> current = currentManifest(context);
        Map<String, String> reference = referenceManifest(context, referenceTaskId);
        if (current.isEmpty() || reference.isEmpty()) {
            return Evidence.UNKNOWN;
        }
        String referenceSha = lookupSha(reference, file);
        if (referenceSha == null) {
            // 文件不在清单覆盖范围（如 .py），或台账上的路径对不上清单键：无法作证
            return Evidence.UNKNOWN;
        }
        String currentSha = lookupSha(current, file);
        if (currentSha == null) {
            return Evidence.FILE_DELETED;
        }
        return referenceSha.equals(currentSha) ? Evidence.FILE_UNCHANGED : Evidence.FILE_MODIFIED;
    }

    /** 台账上的文件路径对到清单键：先精确，再 .java/.class 互转，最后按路径后缀匹配。 */
    private String lookupSha(Map<String, String> manifest, String file) {
        String normalized = ArtifactPathNormalizer.normalize(file);
        if (!StringUtils.hasText(normalized)) {
            return null;
        }
        for (String candidate : pathCandidates(normalized)) {
            String exact = manifest.get(candidate);
            if (exact != null) {
                return exact;
            }
            String suffix = "/" + candidate;
            String matched = null;
            for (Map.Entry<String, String> entry : manifest.entrySet()) {
                if (entry.getKey().equals(candidate) || entry.getKey().endsWith(suffix)) {
                    matched = entry.getValue();
                    break;
                }
            }
            if (matched != null) {
                return matched;
            }
        }
        return null;
    }

    /** 无路径分隔符但含点、且末段不是扩展名：形如 com.x.Foo 的类名。 */
    private boolean looksLikeClassName(String value) {
        if (value.indexOf('/') >= 0) {
            return false;
        }
        int lastDot = value.lastIndexOf('.');
        if (lastDot <= 0) {
            return false;
        }
        return !SOURCE_EXTENSIONS.contains(value.substring(lastDot + 1).toLowerCase(Locale.ROOT));
    }

    /** 台账上的文件路径对到清单键：带扩展名按原样；类名形态同时尝试 .java 与 .class。 */
    private List<String> pathCandidates(String normalized) {
        if (!looksLikeClassName(normalized) && normalized.lastIndexOf('.') > normalized.lastIndexOf('/')) {
            return Collections.singletonList(normalized);
        }
        String path = looksLikeClassName(normalized) ? normalized.replace('.', '/') : normalized;
        return Arrays.asList(path + ".java", path + ".class");
    }

    private Map<String, String> currentManifest(Context context) {
        if (!context.currentManifestLoaded) {
            context.currentManifest = loadManifest(context.currentTask);
            context.currentManifestLoaded = true;
        }
        return context.currentManifest;
    }

    private Map<String, String> referenceManifest(Context context, Long taskId) {
        Map<String, String> cached = context.referenceManifests.get(taskId);
        if (cached != null) {
            return cached;
        }
        Map<String, String> manifest = Collections.emptyMap();
        try {
            Optional<AuditTask> task = auditTaskRepository.findById(taskId);
            if (task.isPresent()) {
                manifest = loadManifest(task.get());
            }
        } catch (Exception ex) {
            log.debug("Reference task unavailable for evidence taskId={}: {}", taskId, ex.getMessage());
        }
        context.referenceManifests.put(taskId, manifest);
        return manifest;
    }

    /** @return 本次任务的组件清单；取不到时返回 null（与「清单为空」区分开）。 */
    private Map<String, String> currentPackages(Context context) {
        if (!context.currentPackagesLoaded) {
            Map<String, String> packages = new HashMap<String, String>();
            try {
                List<ProjectComponent> components =
                        projectComponentRepository.findByAuditTaskId(context.currentTask.getId());
                for (ProjectComponent component : components) {
                    if (component != null && StringUtils.hasText(component.getPackageName())) {
                        packages.put(lower(component.getEcosystem()) + "|" + component.getPackageName().trim(),
                                component.getVersion());
                    }
                }
            } catch (Exception ex) {
                log.debug("Component list unavailable for evidence taskId={}: {}",
                        context.currentTask.getId(), ex.getMessage());
                packages = null;
            }
            context.currentPackages = packages;
            context.currentPackagesLoaded = true;
        }
        return context.currentPackages;
    }

    private Map<String, String> loadManifest(AuditTask task) {
        try {
            List<String> blacklist = blacklistOf(task);
            Optional<Map<String, String>> cached = artifactManifestCacheService.loadCached(task, blacklist);
            if (cached.isPresent()) {
                return cached.get();
            }
            Path artifact = callGraphParseService.resolveUploadedArtifactPath(task.getFileUuid());
            if (artifact == null) {
                return Collections.emptyMap();
            }
            Map<String, String> manifest = artifactManifestCacheService.getOrBuild(task, artifact, blacklist);
            return manifest != null ? manifest : Collections.<String, String>emptyMap();
        } catch (Exception ex) {
            log.debug("Artifact manifest unavailable taskId={}: {}", task.getId(), ex.getMessage());
            return Collections.emptyMap();
        }
    }

    /** 与增量规划同一口径的黑名单（制品清单缓存按它分档案）。 */
    private List<String> blacklistOf(AuditTask task) {
        try {
            ScanOptions options = scanOptionsCodec.decode(task.getScanOptionsJson());
            return ScanScopeSnapshot.from(task.getEngine(), options,
                    callGraphRuntimeConfig.resolvedUnpackMaxDepth()).getBlacklistPatterns();
        } catch (Exception ex) {
            return Collections.emptyList();
        }
    }

    private static String lower(String value) {
        return value != null ? value.trim().toLowerCase(Locale.ROOT) : "";
    }
}
