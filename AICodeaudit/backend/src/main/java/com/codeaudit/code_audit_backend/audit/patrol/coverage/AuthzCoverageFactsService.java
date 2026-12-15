package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ArchiveSourceIdentity;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import javax.annotation.PreDestroy;
import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;

@Slf4j
@Service
public class AuthzCoverageFactsService {
    public static final String VERSION = "authz-coverage-observations/2";
    /** 确定性种子在项目知识库里的固定标题（同键覆盖，每项目恒一行）。 */
    static final String SEED_TITLE = "鉴权控制注册汇总";
    /** 种子正文里列出的注册描述上限。 */
    static final int SEED_MAX_REGISTRATIONS = 5;
    private static final int CACHE_MAX_ENTRIES = 32;
    private static final int CACHE_MAX_CHARS = 2 * 1024 * 1024;
    private static final int CACHE_ITEM_CHARS = 256 * 1024;
    private static final int PRESENTATION_CHARS = 16000;
    private final ObjectMapper mapper = new ObjectMapper();
    private final Map<String, String> cache = new LinkedHashMap<String, String>(16, 0.75f, true);
    private final ConcurrentHashMap<String, FutureTask<String>> computing = new ConcurrentHashMap<String, FutureTask<String>>();
    private final Semaphore computationSlots = new Semaphore(CACHE_MAX_ENTRIES);

    @Value("${ai.audit.interceptor-coverage.facts-injection-enabled:false}")
    private boolean factsInjectionEnabled;

    @Autowired(required = false)
    private EvidenceSnapshotBuilder snapshots;

    /** 工作流 C：确定性种子写入项目知识库（可选装配——缺席时只做按文件注入）。 */
    @Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService projectKnowledgeService;

    public String executionFingerprint() {
        return AuditRunContext.digest(Arrays.asList(VERSION, factsInjectionEnabled, ArchiveSourceIdentity.VERSION,
                FrozenEntryInventory.VERSION, AuthzControlRegistry.VERSION, AuthzCoverageComputer.VERSION));
    }

    public String factsForFile(Long projectId, String sourceFile, ProjectArchiveSession session) {
        if (!factsInjectionEnabled) return null;
        Map<String, Object> observations = sourceFile == null ? failure("COVERAGE_SOURCE_PATH_INVALID")
                : observations(projectId, session, null, sourceFile);
        try {
            return "【控制注册来源观察：声明、入口适用性与运行有效性分别核验；未决项不代表控制存在或缺失】\n"
                    + mapper.writeValueAsString(observations);
        } catch (IOException exception) {
            return null;
        }
    }

    public Map<String, Object> observationsForEntries(Long projectId, ProjectArchiveSession session,
            Collection<String> entryKeys) {
        return !factsInjectionEnabled ? null : observations(projectId, session, entryKeys, null);
    }

    private Map<String, Object> observations(Long projectId, ProjectArchiveSession session,
            Collection<String> entryKeys, String sourceFile) {
        if (projectId == null || projectId <= 0 || session == null) return failure("COVERAGE_SOURCE_UNBOUND");
        try {
            String normalized = sourceFile == null ? null : canonicalPath(sourceFile);
            if (sourceFile != null && normalized == null) return failure("COVERAGE_SOURCE_PATH_INVALID");
            ArchiveSourceIdentity identity = session.verifySourceIdentity();
            AuditEvidenceSnapshot snapshot = null;
            List<EntryVariant> entries = Collections.emptyList();
            if (session.getBoundSnapshotId() != null) {
                if (!projectId.equals(session.getBoundProjectId()) || snapshots == null)
                    return failure("COVERAGE_SNAPSHOT_BINDING_INVALID");
                snapshot = snapshots.requireReady(projectId, session.getBoundSnapshotId());
                if (!identity.getArtifactRef().equals(java.nio.file.Paths.get(snapshot.getArtifactRef()).toAbsolutePath().normalize().toString())
                        || !identity.getArtifactSha256().equals(snapshot.getArtifactSha256())
                        || !Objects.equals(session.getBoundFactsDigest(), snapshot.getFactsDigest())
                        || !Objects.equals(session.getBoundInventoryVersion(), snapshot.getInventoryVersion())
                        || !Objects.equals(session.getBoundExtractorVersion(), snapshot.getExtractorVersion()))
                    return failure("COVERAGE_SNAPSHOT_SOURCE_CHANGED");
                entries = FrozenEntryInventory.read(snapshot, projectId, session.getBoundSnapshotId(), mapper);
            }
            final Map<String, Object> binding = new TreeMap<String, Object>();
            binding.put("projectId", projectId);
            binding.put("snapshotId", snapshot == null ? null : snapshot.getId());
            binding.put("kind", snapshot == null ? "SOURCE_ONLY" : "FROZEN_SNAPSHOT");
            binding.put("artifactSha256", identity.getArtifactSha256());
            binding.put("effectiveSha256", identity.getEffectiveSha256());
            binding.put("sourceIdentity", identity.fingerprint());
            binding.put("factsDigest", snapshot == null ? null : snapshot.getFactsDigest());
            binding.put("entriesDigest", snapshot == null ? null : AuditRunContext.digest(snapshot.getEntriesJson()));
            binding.put("inventoryVersion", snapshot == null ? null : snapshot.getInventoryVersion());
            binding.put("extractorVersion", snapshot == null ? null : snapshot.getExtractorVersion());
            binding.put("readerVersion", FrozenEntryInventory.VERSION);
            binding.put("registryVersion", AuthzControlRegistry.VERSION);
            binding.put("matcherVersion", AuthzCoverageComputer.VERSION);
            binding.put("observationVersion", VERSION);
            binding.put("configFingerprint", executionFingerprint());
            String key = AuditRunContext.digest(binding);
            final List<EntryVariant> population = entries;
            String encoded = cached(key);
            if (encoded == null) {
                FutureTask<String> task = new FutureTask<String>(() -> {
                    String existing = cached(key);
                    if (existing != null) return existing;
                    Map<String, Object> bundle = build(binding, population, AuthzControlRegistry.extract(session));
                    String value = mapper.writeValueAsString(bundle);
                    session.verifySourceIdentity();
                    if ("COMPLETE_BOUNDED_SCAN".equals(bundle.get("extractionState"))) {
                        remember(key, value);
                        seedProjectKnowledge(projectId, bundle);
                    }
                    return value;
                });
                FutureTask<String> running = computing.get(key);
                boolean owner = false;
                if (running == null) {
                    if (!computationSlots.tryAcquire()) return failure("COVERAGE_COMPUTE_LIMIT");
                    running = computing.putIfAbsent(key, task);
                    owner = running == null;
                    if (owner) running = task;
                    else computationSlots.release();
                }
                try {
                    if (owner) task.run();
                    encoded = running.get();
                } finally {
                    if (owner) { computing.remove(key, running); computationSlots.release(); }
                }
            }
            session.verifySourceIdentity();
            return present(mapper.readValue(encoded, Map.class), entryKeys, normalized);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return failure("COVERAGE_INTERRUPTED");
        } catch (Exception exception) {
            log.warn("[CoverageFacts] 同源观察不可用 projectId={} reason={}", projectId, exception.getClass().getSimpleName());
            return failure("COVERAGE_SOURCE_UNAVAILABLE");
        }
    }

    private Map<String, Object> build(Map<String, Object> binding, List<EntryVariant> entries, AuthzControlRegistry registry) {
        Map<String, Object> bundle = new TreeMap<String, Object>();
        bundle.put("observationVersion", VERSION);
        bundle.put("binding", binding);
        bundle.put("extractionState", registry.extractionState());
        bundle.put("supportedSurface", "Bounded Java/Spring and servlet XML registration text; path matching is a candidate, not framework execution semantics");
        List<String> debts = new ArrayList<String>(registry.extractionDebts());
        debts.add("REGISTRATION_SCOPE_UNRESOLVED");
        if (binding.get("snapshotId") == null) debts.add("ENTRY_SNAPSHOT_UNBOUND");
        bundle.put("debts", debts);
        List<Map<String, Object>> registrations = new ArrayList<Map<String, Object>>();
        for (AuthzControlRegistry.Registration registration : registry.registrations()) registrations.add(registration(registration));
        registrations.sort(Comparator.comparing(registration -> String.valueOf(registration.get("sourceRef"))));
        bundle.put("registrations", registrations);
        List<Map<String, Object>> observations = new ArrayList<Map<String, Object>>();
        for (EntryVariant entry : entries) {
            Map<String, Object> observed = new TreeMap<String, Object>();
            observed.put("entryKey", entry.getEntryKey()); observed.put("handlerRef", entry.getHandlerRef());
            observed.put("sourceFile", entry.getSourceFile()); observed.put("startLine", entry.getStartLine());
            observed.put("entryKind", entry.getEntryKind()); observed.put("transportBinding", entry.getTransportBinding());
            observed.put("mountChain", entry.getMountChain()); observed.put("controlBindings", entry.getControlBindings());
            observed.put("resolution", entry.getResolution()); observed.put("applicability", "UNRESOLVED");
            observed.put("effectiveness", "UNRESOLVED");
            Object route = entry.getTransportBinding().get("route");
            AuthzCoverageComputer.Verdict candidate = AuthzCoverageComputer.coverageOf(route instanceof String ? (String) route : null, registry);
            observed.put("pathCandidate", candidate.coverage().name());
            List<String> refs = new ArrayList<String>();
            for (AuthzControlRegistry.Registration matched : candidate.matched()) refs.add((String) registration(matched).get("registrationRef"));
            observed.put("candidateRegistrationRefs", refs);
            observations.add(observed);
        }
        observations.sort(Comparator.comparing(observed -> (String) observed.get("entryKey")));
        bundle.put("entries", observations);
        return bundle;
    }

    private Map<String, Object> registration(AuthzControlRegistry.Registration registration) {
        Map<String, Object> observed = new TreeMap<String, Object>();
        observed.put("kind", registration.kind().name()); observed.put("sourceRef", registration.sourceRef());
        observed.put("include", registration.includePatterns()); observed.put("exclude", registration.excludePatterns());
        observed.put("registrationRef", AuditRunContext.digest(observed));
        observed.put("applicability", "UNRESOLVED"); observed.put("effectiveness", "UNRESOLVED");
        return observed;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> present(Map<String, Object> bundle, Collection<String> requested, String sourceFile) throws IOException {
        List<Map<String, Object>> population = (List<Map<String, Object>>) bundle.get("entries");
        Set<String> keys = requested == null ? null : new LinkedHashSet<String>(requested);
        List<Map<String, Object>> selected = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> entry : population) {
            if (keys != null && !keys.contains(entry.get("entryKey"))) continue;
            if (sourceFile != null && !sourceFile.equals(canonicalPath((String) entry.get("sourceFile")))) continue;
            selected.add(entry);
            if (keys != null) keys.remove(entry.get("entryKey"));
        }
        List<String> debts = (List<String>) bundle.get("debts");
        if (keys != null && !keys.isEmpty()) debts.add("REQUESTED_ENTRY_NOT_IN_SNAPSHOT");
        if (sourceFile != null && selected.isEmpty()) debts.add("FINDING_ENTRY_ASSOCIATION_UNRESOLVED");
        List<Map<String, Object>> registrations = (List<Map<String, Object>>) bundle.get("registrations");
        int selectedCount = selected.size(), registrationCount = registrations.size(), debtCount = debts.size();
        if (selected.size() > 32) selected = new ArrayList<Map<String, Object>>(selected.subList(0, 32));
        if (registrations.size() > 24) registrations = new ArrayList<Map<String, Object>>(registrations.subList(0, 24));
        if (debts.size() > 20) debts = new ArrayList<String>(debts.subList(0, 20));
        bundle.put("entries", selected); bundle.put("registrations", registrations); bundle.put("debts", debts);
        bundle.put("entryPopulationCount", population.size()); bundle.put("selectedEntryCount", selectedCount);
        bundle.put("registrationCount", registrationCount); bundle.put("debtCount", debtCount);
        bundle.put("missingRequestedEntryCount", keys == null ? 0 : keys.size());
        while (true) {
            bundle.put("omittedEntryCount", selectedCount - selected.size());
            bundle.put("omittedRegistrationCount", registrationCount - registrations.size());
            bundle.put("omittedDebtCount", debtCount - debts.size());
            bundle.put("presentationState", selectedCount == selected.size() && registrationCount == registrations.size()
                    && debtCount == debts.size() ? "COMPLETE_SELECTION" : "PARTIAL");
            if (mapper.writeValueAsString(bundle).length() <= PRESENTATION_CHARS) return bundle;
            if (!selected.isEmpty()) selected.remove(selected.size() - 1);
            else if (!registrations.isEmpty()) registrations.remove(registrations.size() - 1);
            else if (!debts.isEmpty()) debts.remove(debts.size() - 1);
            else return failure("COVERAGE_PRESENTATION_LIMIT");
        }
    }

    private static String canonicalPath(String path) {
        if (path == null) return null;
        while (path.startsWith("./")) path = path.substring(2);
        if (path.isEmpty() || path.startsWith("/") || path.contains("\\") || path.contains(":")) return null;
        for (String part : path.split("/", -1)) if (part.isEmpty() || ".".equals(part) || "..".equals(part)) return null;
        return path;
    }

    private Map<String, Object> failure(String reason) {
        Map<String, Object> result = new TreeMap<String, Object>();
        result.put("observationVersion", VERSION); result.put("resolution", "UNRESOLVED");
        result.put("debts", Collections.singletonList(reason));
        return result;
    }

    private String cached(String key) {
        synchronized (cache) { return cache.get(key); }
    }

    private void remember(String key, String value) {
        if (value.length() > CACHE_ITEM_CHARS) return;
        synchronized (cache) {
            cache.put(key, value);
            int chars = 0;
            for (String cached : cache.values()) chars += cached.length();
            Iterator<Map.Entry<String, String>> oldest = cache.entrySet().iterator();
            while ((cache.size() > CACHE_MAX_ENTRIES || chars > CACHE_MAX_CHARS) && oldest.hasNext()) {
                chars -= oldest.next().getValue().length(); oldest.remove();
            }
        }
    }

    /**
     * 确定性种子：提取完整时把「制品内有哪些鉴权控制注册」写成一条项目知识（每项目恒一行）。
     * 这是项目级汇总，不绑定单个文件，sourceFile / fileHash 为空（不参与指纹失效，
     * 制品变化时整行置 STALE，待下次覆盖计算重新写入）。没有提取到注册时不写——
     * 「0 条」不携带信息，注入审计反而会被读成「项目没有鉴权」。
     */
    void seedProjectKnowledge(Long projectId, Map<String, Object> bundle) {
        com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService service = projectKnowledgeService;
        if (service == null || registrationsOf(bundle).isEmpty()) return;
        try {
            com.codeaudit.code_audit_backend.model.ProjectKnowledge knowledge = new com.codeaudit.code_audit_backend.model.ProjectKnowledge();
            knowledge.setProjectId(projectId);
            knowledge.setKind(com.codeaudit.code_audit_backend.model.ProjectKnowledge.Kind.AUTHZ_CONTROL);
            knowledge.setTitle(SEED_TITLE);
            knowledge.setContent(seedContent(bundle));
            knowledge.setOrigin(com.codeaudit.code_audit_backend.model.ProjectKnowledge.Origin.DETERMINISTIC);
            service.record(knowledge);
        } catch (Exception exception) {
            log.warn("[CoverageFacts] 确定性种子写入失败 projectId={} reason={}", projectId, exception.getMessage());
        }
    }

    /** 从覆盖观察结果里取种子正文：注册总数、前 5 条注册描述、入口文件数与入口数。 */
    static String seedContent(Map<String, Object> bundle) {
        List<Map<String, Object>> registrations = registrationsOf(bundle);
        List<Map<String, Object>> entries = entriesOf(bundle);
        List<String> descriptions = new ArrayList<String>();
        for (int index = 0; index < registrations.size() && index < SEED_MAX_REGISTRATIONS; index++)
            descriptions.add(registrationDescription(registrations.get(index)));
        Set<String> files = new HashSet<String>();
        for (Map<String, Object> entry : entries)
            if (entry.get("sourceFile") != null) files.add(String.valueOf(entry.get("sourceFile")));
        return seedContent(registrations.size(), descriptions, files.size(), entries.size());
    }

    static String registrationDescription(Map<String, Object> registration) {
        return registration.get("kind") + " include=" + registration.get("include")
                + " exclude=" + registration.get("exclude") + " 源 " + registration.get("sourceRef");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> registrationsOf(Map<String, Object> bundle) {
        Object registrations = bundle == null ? null : bundle.get("registrations");
        return registrations instanceof List ? (List<Map<String, Object>>) registrations : Collections.<Map<String, Object>>emptyList();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> entriesOf(Map<String, Object> bundle) {
        Object entries = bundle == null ? null : bundle.get("entries");
        return entries instanceof List ? (List<Map<String, Object>>) entries : Collections.<Map<String, Object>>emptyList();
    }

    @PreDestroy
    void clearCache() {
        synchronized (cache) { cache.clear(); }
    }

    static String seedContent(int totalRegistrations, List<String> registrationDescriptions, int coveredFiles, int totalEntries) {
        StringBuilder content = new StringBuilder();
        content.append("制品内提取到鉴权控制注册 ").append(totalRegistrations)
                .append(" 条，事实覆盖入口文件 ").append(coveredFiles).append('/').append(totalEntries).append('：');
        for (int index = 0; index < registrationDescriptions.size(); index++) {
            if (index > 0) content.append('；');
            content.append(registrationDescriptions.get(index));
        }
        if (totalRegistrations > registrationDescriptions.size()) content.append("；等共 ").append(totalRegistrations).append(" 条");
        return content.toString();
    }
}
