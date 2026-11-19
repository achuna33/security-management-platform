package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.scan.inventory.AuthzControlRegistry;
import com.codeaudit.code_audit_backend.utils.RepoRootResolver;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * TODO-212/PR-I（TODO-221）：已验证防护论证记忆——同项目跨入口复用（token 经济性 + 判定一致性）。
 *
 * <p>形态：控制注册条目（sourceRef + pattern 集）→ 论证摘要。巡检 rejected/sustain 且
 * authz_present=是 + control_effective=是 时记录；同项目后续入口被同一条目覆盖时预注入
 * 「已论证有效」提示——Agent 只做差量论证（路由在 pattern 内/未被 exclude/实现未变更）。</p>
 *
 * <p>纪律（方案 §4.9）：① 失效——控制条目源文件内容指纹变化即失效（hash 比对）；
 * ② 记忆只加速不裁决——差量论证仍须 Agent 完成并引代码，提示文案显式声明；
 * ③ 持久化——文件背书（data/patrol-memory/{projectId}.json），重启不失；有界 LRU。</p>
 */
@Slf4j
@Service
public class PatrolMemoryService {

    private static final int MAX_ENTRIES_PER_PROJECT = 500;

    @Value("${ai.audit.patrol-memory.enabled:false}")
    private boolean enabled;

    /** projectId → (controlKey → 记忆)。进程内缓存，文件为权威。 */
    private final Map<Long, LinkedHashMap<String, MemoryEntry>> cache =
            new java.util.concurrent.ConcurrentHashMap<Long, LinkedHashMap<String, MemoryEntry>>();

    public boolean isEnabled() {
        return enabled;
    }

    /** 测试缝：单测翻转开关（生产经 @Value 注入）。 */
    void setEnabled(boolean value) {
        this.enabled = value;
    }

    /** 记忆条目：控制条目身份 + 源文件指纹（失效锚）+ 论证摘要。 */
    public static final class MemoryEntry {
        public String controlKey;
        public String sourceRef;
        public String fileHash;
        public String summary;
        public String entryLogicalId;
        public String recordedAt;

        MemoryEntry() {
        }
    }

    /** 控制条目身份键：来源定位 + pattern 集（同条目跨批次稳定）。 */
    public static String controlKey(AuthzControlRegistry.Registration registration) {
        return registration.sourceRef() + "|" + registration.includePatterns()
                + "|" + registration.excludePatterns();
    }

    /** 记录一条已验证防护论证（同键覆盖刷新）。 */
    public void record(Long projectId, String controlKey, String sourceRef, String fileHash,
                       String summary, String entryLogicalId) {
        if (!enabled || projectId == null || controlKey == null || summary == null) {
            return;
        }
        try {
            LinkedHashMap<String, MemoryEntry> map = load(projectId);
            synchronized (map) {
                MemoryEntry entry = new MemoryEntry();
                entry.controlKey = controlKey;
                entry.sourceRef = sourceRef;
                entry.fileHash = fileHash;
                entry.summary = summary.length() > 400 ? summary.substring(0, 400) : summary;
                entry.entryLogicalId = entryLogicalId;
                entry.recordedAt = java.time.LocalDateTime.now().toString();
                map.put(controlKey, entry);
                while (map.size() > MAX_ENTRIES_PER_PROJECT) {
                    map.remove(map.keySet().iterator().next());
                }
                flush(projectId, map);
            }
        } catch (Exception e) {
            log.warn("[PatrolMemory] 记忆写入失败（忽略——记忆是加速器不是依赖）: {}", e.getMessage());
        }
    }

    /** 命中查询：键在且源文件指纹一致才有效（指纹变化=实现可能已改，记忆失效）。 */
    public MemoryEntry validHit(Long projectId, String controlKey, String currentFileHash) {
        if (!enabled || projectId == null || controlKey == null || currentFileHash == null || currentFileHash.trim().isEmpty()) {
            return null;
        }
        LinkedHashMap<String, MemoryEntry> map = load(projectId);
        synchronized (map) {
            MemoryEntry entry = map.get(controlKey);
            if (entry == null) {
                return null;
            }
            if (entry.fileHash == null || !entry.fileHash.equals(currentFileHash)) {
                return null; // 失效纪律：源文件变更即失效
            }
            return entry;
        }
    }

    /** 命中提示文案（记忆只加速不裁决——差量论证纪律写进提示）。 */
    public static String hintText(MemoryEntry entry) {
        return "【历史控制调查线索（不是当前控制或政策证明）】来源 " + entry.sourceRef
                + "，原观察入口 " + entry.entryLogicalId + "，记录时间 " + entry.recordedAt
                + "，历史摘要: " + entry.summary + "。记忆只加速不裁决；差量论证须重新核对当前入口、"
                + "应用装配、控制实现与适用政策，control_effective仍未决，不得仅凭记忆取得判定资格。";
    }

    public static String scopedControlKey(String sourceFingerprint, String entryIdentity,
            AuthzControlRegistry.Registration registration) {
        return "patrol-memory/2:" + com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext.digest(
                java.util.Arrays.asList(LegacyEntryIdentity.VERSION, sourceFingerprint, entryIdentity,
                        registration.kind().name(), controlKey(registration)));
    }

    private LinkedHashMap<String, MemoryEntry> load(Long projectId) {
        LinkedHashMap<String, MemoryEntry> map = cache.get(projectId);
        if (map != null) {
            return map;
        }
        LinkedHashMap<String, MemoryEntry> loaded = new LinkedHashMap<String, MemoryEntry>();
        Path file = memoryFile(projectId);
        if (Files.isRegularFile(file)) {
            try {
                JSONObject obj = JSON.parseObject(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
                if (obj != null && obj.containsKey("entries")) {
                    for (Object e : obj.getJSONArray("entries")) {
                        JSONObject jo = (JSONObject) e;
                        MemoryEntry entry = new MemoryEntry();
                        entry.controlKey = jo.getString("controlKey");
                        entry.sourceRef = jo.getString("sourceRef");
                        entry.fileHash = jo.getString("fileHash");
                        entry.summary = jo.getString("summary");
                        entry.entryLogicalId = jo.getString("entryLogicalId");
                        entry.recordedAt = jo.getString("recordedAt");
                        if (entry.controlKey != null) {
                            loaded.put(entry.controlKey, entry);
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("[PatrolMemory] 记忆文件读取失败（按空记忆起步）: {}", e.getMessage());
            }
        }
        cache.put(projectId, loaded);
        return loaded;
    }

    private void flush(Long projectId, LinkedHashMap<String, MemoryEntry> map) throws IOException {
        Path file = memoryFile(projectId);
        Files.createDirectories(file.getParent());
        JSONObject obj = new JSONObject();
        obj.put("entries", new java.util.ArrayList<MemoryEntry>(map.values()));
        Files.write(file, JSON.toJSONString(obj).getBytes(StandardCharsets.UTF_8));
    }

    private static Path memoryFile(Long projectId) {
        return RepoRootResolver.resolveRepoRoot().resolve("data").resolve("patrol-memory")
                .resolve(projectId + ".json");
    }
}
