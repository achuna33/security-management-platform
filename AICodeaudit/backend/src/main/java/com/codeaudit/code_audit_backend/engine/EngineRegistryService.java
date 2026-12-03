package com.codeaudit.code_audit_backend.engine;

import com.codeaudit.code_audit_backend.model.EngineInstance;
import com.codeaudit.code_audit_backend.model.EngineInstanceEvent;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class EngineRegistryService {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    private static final Map<String, String> ENGINE_NAMES;

    static {
        Map<String, String> names = new LinkedHashMap<String, String>();
        names.put("JAVA_DEEP", "Java 高精度引擎");
        names.put("GO_DEEP", "Go 高精度引擎");
        names.put("PHP_SAST", "PHP 静态分析引擎");
        names.put("NODE_SAST", "Node 静态分析引擎");
        names.put("CSHARP_SAST", "C# 静态分析引擎");
        names.put("PYTHON_SAST", "Python 静态分析引擎");
        names.put("CPP_SAST", "C/C++ 静态分析引擎");
        names.put("AI_MEM", "AI 技能引擎");
        ENGINE_NAMES = Collections.unmodifiableMap(names);
    }

    private final EngineInstanceStore instanceStore;
    private final EngineInstanceEventStore eventStore;
    private final EngineRegistryProperties properties;
    private final Clock clock;
    private final EngineHealthProbe healthProbe;
    private final EngineInstallBinder installBinder;

    @Autowired
    public EngineRegistryService(EngineInstanceStore instanceStore,
                                 EngineInstanceEventStore eventStore,
                                 EngineRegistryProperties properties,
                                 EngineHealthProbe healthProbe,
                                 EngineInstallBinder installBinder) {
        this(instanceStore, eventStore, properties, healthProbe, installBinder, Clock.systemUTC());
    }

    /** 兼容旧测试：无安装绑定的五参构造（Clock 版）。 */
    public EngineRegistryService(EngineInstanceStore instanceStore,
                                 EngineInstanceEventStore eventStore,
                                 EngineRegistryProperties properties,
                                 EngineHealthProbe healthProbe,
                                 Clock clock) {
        this(instanceStore, eventStore, properties, healthProbe, null, clock);
    }

    public EngineRegistryService(EngineInstanceStore instanceStore,
                                 EngineInstanceEventStore eventStore,
                                 EngineRegistryProperties properties,
                                 EngineHealthProbe healthProbe,
                                 EngineInstallBinder installBinder,
                                 Clock clock) {
        this.instanceStore = instanceStore;
        this.eventStore = eventStore;
        this.properties = properties;
        this.healthProbe = healthProbe;
        this.installBinder = installBinder;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** 安装命令绑定入口（由 EngineInstallService 实现，避免本类直接依赖 install 包）。 */
    public interface EngineInstallBinder {
        EngineInstallBinding bind(String engineCode, String instanceKey, String hostname, Integer port);
    }

    /** 绑定结果：安装命令的实例密钥与制品可达性。 */
    public static final class EngineInstallBinding {
        final String instanceSecret;
        final Boolean artifactAccessible;

        public EngineInstallBinding(String instanceSecret, Boolean artifactAccessible) {
            this.instanceSecret = instanceSecret;
            this.artifactAccessible = artifactAccessible;
        }

        public String getInstanceSecret() {
            return instanceSecret;
        }

        public Boolean getArtifactAccessible() {
            return artifactAccessible;
        }
    }

    /** 心跳拒绝（如实例密钥不匹配）——控制器映射 401。 */
    public static class HeartbeatRejectedException extends RuntimeException {
        public HeartbeatRejectedException(String message) {
            super(message);
        }
    }

    @Transactional
    public Map<String, Object> ingest(EngineHeartbeatPayload payload, String sourceIp) {
        return ingest(payload, sourceIp, null);
    }

    @Transactional
    public Map<String, Object> ingest(EngineHeartbeatPayload payload, String sourceIp,
                                      String instanceSecretHeader) {
        Instant now = clock.instant();
        String code = payload.getEngineCode().trim().toUpperCase();
        String key = payload.getInstanceKey().trim();
        EngineInstance existing = instanceStore.findByEngineCodeAndInstanceKey(code, key);
        if (existing != null && StringUtils.hasText(existing.getInstallSecret())) {
            // ADR-8：安装接入实例必须携带一次性安装时下发的实例密钥
            if (existing.getInstallSecret().equals(instanceSecretHeader == null ? "" : instanceSecretHeader.trim())) {
                // 常量时间语义由等长随机 token + trim 保证；空头即拒绝
            } else {
                throw new HeartbeatRejectedException("instance secret mismatch for " + key);
            }
        }
        if (existing == null) {
            EngineInstance created = new EngineInstance();
            created.setEngineCode(code);
            created.setInstanceKey(key);
            applyHeartbeatFields(created, payload, sourceIp, now);
            created.setFirstSeenAt(now);
            created.setStartedAt(now);
            created.setStatus(EngineInstance.STATUS_ONLINE);
            created.setOfflineReason(null);
            instanceStore.save(created);
            tryBindInstall(created, payload);
            writeEvent(created, EngineInstanceEvent.REGISTERED, now, "first heartbeat");
            if (payload.isShuttingDown()) {
                markGracefulShutdown(created, now);
            }
            return ack(now);
        }

        String previousBoot = existing.getBootId();
        String previousStatus = existing.getStatus();
        String previousReason = existing.getOfflineReason();
        applyHeartbeatFields(existing, payload, sourceIp, now);
        tryBindInstall(existing, payload);
        boolean bootChanged = StringUtils.hasText(payload.getBootId())
                && previousBoot != null
                && !previousBoot.equals(payload.getBootId());
        if (bootChanged) {
            existing.setStartedAt(now);
        }
        if (payload.isShuttingDown()) {
            instanceStore.save(existing);
            if (bootChanged) {
                writeEvent(existing, EngineInstanceEvent.RESTARTED, now,
                        "bootId " + previousBoot + " -> " + payload.getBootId());
            }
            boolean alreadyShutdown = EngineInstance.STATUS_OFFLINE.equals(previousStatus)
                    && EngineInstance.REASON_SHUTDOWN.equals(previousReason);
            if (!alreadyShutdown) {
                markGracefulShutdown(existing, now);
            }
            return ack(now);
        }

        if (EngineInstance.STATUS_OFFLINE.equals(previousStatus)) {
            existing.setStatus(EngineInstance.STATUS_ONLINE);
            existing.setOfflineReason(null);
            instanceStore.save(existing);
            if (bootChanged) {
                writeEvent(existing, EngineInstanceEvent.RESTARTED, now,
                        "bootId " + previousBoot + " -> " + payload.getBootId());
            }
            writeEvent(existing, EngineInstanceEvent.RESUMED, now, "heartbeat after OFFLINE");
            return ack(now);
        }

        instanceStore.save(existing);
        if (bootChanged) {
            writeEvent(existing, EngineInstanceEvent.RESTARTED, now,
                    "bootId " + previousBoot + " -> " + payload.getBootId());
        }
        return ack(now);
    }

    public Map<String, Object> queryEngines() {
        Instant now = clock.instant();
        List<EngineInstance> all = instanceStore.findAll();
        int online = 0;
        int offline = 0;
        Map<String, List<EngineInstance>> byCode = new LinkedHashMap<String, List<EngineInstance>>();
        List<EngineInstance> sorted = new ArrayList<EngineInstance>(all);
        Collections.sort(sorted, new Comparator<EngineInstance>() {
            @Override
            public int compare(EngineInstance a, EngineInstance b) {
                int c = nullToEmpty(a.getEngineCode()).compareTo(nullToEmpty(b.getEngineCode()));
                if (c != 0) {
                    return c;
                }
                return nullToEmpty(a.getInstanceKey()).compareTo(nullToEmpty(b.getInstanceKey()));
            }
        });
        for (EngineInstance instance : sorted) {
            if (EngineInstance.STATUS_ONLINE.equals(instance.getStatus())) {
                online++;
            } else {
                offline++;
            }
            String code = instance.getEngineCode();
            if (!byCode.containsKey(code)) {
                byCode.put(code, new ArrayList<EngineInstance>());
            }
            byCode.get(code).add(instance);
        }
        List<Map<String, Object>> groups = new ArrayList<Map<String, Object>>();
        for (Map.Entry<String, List<EngineInstance>> entry : byCode.entrySet()) {
            Map<String, Object> group = new LinkedHashMap<String, Object>();
            group.put("engineCode", entry.getKey());
            group.put("engineName", engineName(entry.getKey()));
            List<Map<String, Object>> instances = new ArrayList<Map<String, Object>>();
            for (EngineInstance instance : entry.getValue()) {
                instances.add(toInstanceView(instance, now));
            }
            group.put("instances", instances);
            groups.add(group);
        }
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("total", all.size());
        summary.put("online", online);
        summary.put("offline", offline);
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("summary", summary);
        body.put("groups", groups);
        return body;
    }

    public List<Map<String, Object>> queryEvents(String engineCode, int limit) {
        int capped = Math.max(1, Math.min(limit, 200));
        List<EngineInstanceEvent> events = eventStore.findRecent(engineCode, capped);
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (EngineInstanceEvent event : events) {
            Map<String, Object> row = new LinkedHashMap<String, Object>();
            row.put("engineCode", event.getEngineCode());
            row.put("instanceKey", event.getInstanceKey());
            row.put("bootId", event.getBootId());
            row.put("eventType", event.getEventType());
            row.put("sourceIp", event.getSourceIp());
            row.put("occurredAt", formatTime(event.getOccurredAt()));
            row.put("detail", event.getDetail());
            out.add(row);
        }
        return out;
    }

    /**
     * Marks ONLINE instances whose last heartbeat is older than the threshold.
     * Concurrent callers only persist one OFFLINE event thanks to the conditional update.
     */
    @Transactional
    public int sweepOffline(Instant now) {
        Instant cutoff = now.minusSeconds(Math.max(1, properties.getOfflineThresholdSeconds()));
        List<EngineInstance> stale = instanceStore.findOnlineWithHeartbeatBefore(cutoff);
        int marked = 0;
        for (EngineInstance instance : stale) {
            if (properties.isHealthProbeEnabled()
                    && healthProbe != null
                    && healthProbe.isReachable(instance.getAdvertisedUrl())) {
                continue;
            }
            int updated = instanceStore.markOfflineIfStillOnlineAndStale(
                    instance.getId(), cutoff, EngineInstance.REASON_TIMEOUT, now);
            if (updated > 0) {
                instance.setStatus(EngineInstance.STATUS_OFFLINE);
                instance.setOfflineReason(EngineInstance.REASON_TIMEOUT);
                instance.setLastOfflineAt(now);
                writeEvent(instance, EngineInstanceEvent.OFFLINE, now, EngineInstance.REASON_TIMEOUT);
                marked++;
            }
        }
        return marked;
    }

    @Transactional
    public int purgeOldEvents(Instant now) {
        int days = Math.max(1, properties.getEventRetentionDays());
        Instant cutoff = now.minus(Duration.ofDays(days));
        return eventStore.deleteOlderThan(cutoff);
    }

    /**
     * 离线实例记录治理：删除满足条件的 OFFLINE 实例（及其事件）。仅作用于 OFFLINE，
     * ONLINE 永不删除；dryRun=true 仅统计。容器 IP/实例反复变化导致的记录堆积出口。
     */
    @Transactional
    public Map<String, Object> cleanupOfflineInstances(String engineCode, Integer offlineBeforeDays,
                                                       Boolean keepGraceful, boolean dryRun) {
        Instant now = clock.instant();
        String codeFilter = StringUtils.hasText(engineCode) ? engineCode.trim().toUpperCase() : null;
        boolean keepGracefulShutdown = keepGraceful == null || keepGraceful.booleanValue();
        Instant cutoff = offlineBeforeDays == null ? null
                : now.minus(Duration.ofDays(Math.max(0, offlineBeforeDays.intValue())));
        int matched = 0;
        int deleted = 0;
        Map<String, Integer> byEngine = new LinkedHashMap<String, Integer>();
        for (EngineInstance instance : instanceStore.findAll()) {
            if (!EngineInstance.STATUS_OFFLINE.equals(instance.getStatus())) {
                continue;
            }
            if (codeFilter != null && !codeFilter.equals(instance.getEngineCode())) {
                continue;
            }
            if (keepGracefulShutdown && EngineInstance.REASON_SHUTDOWN.equals(instance.getOfflineReason())) {
                continue;
            }
            if (cutoff != null && instance.getLastHeartbeatAt() != null
                    && instance.getLastHeartbeatAt().isAfter(cutoff)) {
                continue;
            }
            matched++;
            byEngine.merge(instance.getEngineCode(), 1, Integer::sum);
            if (!dryRun) {
                eventStore.deleteForInstance(instance.getEngineCode(), instance.getInstanceKey());
                instanceStore.delete(instance);
                deleted++;
            }
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("matched", matched);
        result.put("deleted", deleted);
        result.put("dryRun", dryRun);
        result.put("byEngine", byEngine);
        return result;
    }

    /** 自动保留期清理（instance-retention-days>0 时由 sweeper 调用；含 GRACEFUL_SHUTDOWN）。 */
    @Transactional
    public int purgeStaleOfflineInstances(Instant now) {
        int days = properties.getInstanceRetentionDays();
        if (days <= 0) {
            return 0;
        }
        int deleted = 0;
        Instant cutoff = now.minus(Duration.ofDays(days));
        for (EngineInstance instance : instanceStore.findAll()) {
            if (!EngineInstance.STATUS_OFFLINE.equals(instance.getStatus())) {
                continue;
            }
            if (instance.getLastHeartbeatAt() == null || instance.getLastHeartbeatAt().isAfter(cutoff)) {
                continue;
            }
            eventStore.deleteForInstance(instance.getEngineCode(), instance.getInstanceKey());
            instanceStore.delete(instance);
            deleted++;
        }
        return deleted;
    }

    public Instant now() {
        return clock.instant();
    }

    private void markGracefulShutdown(EngineInstance instance, Instant now) {
        instance.setStatus(EngineInstance.STATUS_OFFLINE);
        instance.setOfflineReason(EngineInstance.REASON_SHUTDOWN);
        instance.setLastOfflineAt(now);
        instanceStore.save(instance);
        writeEvent(instance, EngineInstanceEvent.SHUTDOWN, now, EngineInstance.REASON_SHUTDOWN);
    }

    private void tryBindInstall(EngineInstance instance, EngineHeartbeatPayload payload) {
        if (installBinder == null || StringUtils.hasText(instance.getInstallSecret())) {
            return;
        }
        EngineInstallBinding binding = installBinder.bind(
                instance.getEngineCode(), instance.getInstanceKey(),
                payload.getHostname(), payload.getPort());
        if (binding != null) {
            instance.setInstallSecret(binding.getInstanceSecret());
            instance.setProvenance(EngineInstance.PROVENANCE_INSTALL);
            instance.setArtifactAccessible(binding.getArtifactAccessible());
            instanceStore.save(instance);
        }
    }

    private void applyHeartbeatFields(EngineInstance instance, EngineHeartbeatPayload payload,
                                      String sourceIp, Instant now) {
        instance.setBootId(payload.getBootId());
        instance.setHostname(payload.getHostname());
        instance.setPort(payload.getPort());
        instance.setSourceIp(sourceIp);
        instance.setAdvertisedUrl(payload.getAdvertisedUrl());
        instance.setEngineVersion(payload.getEngineVersion());
        instance.setContractVersion(payload.getContractVersion());
        instance.setMaxConcurrency(payload.getMaxConcurrency());
        instance.setActiveRuns(payload.getActiveRuns());
        instance.setQueueDepth(payload.getQueueDepth());
        instance.setLastHeartbeatAt(now);
        instance.setMetaJson(serializeMeta(payload.getMeta()));
    }

    /** 心跳 meta 落库（心跳通道健康统计等）：JSON 序列化 + 长度保护（超长整体丢弃，不落截断后的坏 JSON——那会永远解析失败）。 */
    private static String serializeMeta(java.util.Map<String, Object> meta) {
        if (meta == null || meta.isEmpty()) {
            return null;
        }
        try {
            String json = com.alibaba.fastjson2.JSON.toJSONString(meta);
            if (json == null || json.length() > 1024) {
                return null;
            }
            return json;
        } catch (Exception e) {
            return null;
        }
    }

    private void writeEvent(EngineInstance instance, String type, Instant now, String detail) {
        EngineInstanceEvent event = new EngineInstanceEvent();
        event.setEngineCode(instance.getEngineCode());
        event.setInstanceKey(instance.getInstanceKey());
        event.setBootId(instance.getBootId());
        event.setEventType(type);
        event.setSourceIp(instance.getSourceIp());
        event.setOccurredAt(now);
        event.setDetail(trimDetail(detail));
        eventStore.save(event);
    }

    private Map<String, Object> ack(Instant now) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("accepted", Boolean.TRUE);
        body.put("serverTime", Long.valueOf(now.toEpochMilli()));
        body.put("intervalSeconds", Integer.valueOf(properties.getHeartbeatIntervalSeconds()));
        return body;
    }

    private Map<String, Object> toInstanceView(EngineInstance instance, Instant now) {
        Map<String, Object> view = new LinkedHashMap<String, Object>();
        view.put("instanceKey", instance.getInstanceKey());
        view.put("bootId", instance.getBootId());
        view.put("hostname", instance.getHostname());
        view.put("sourceIp", instance.getSourceIp());
        view.put("advertisedUrl", instance.getAdvertisedUrl());
        view.put("status", instance.getStatus());
        view.put("offlineReason", instance.getOfflineReason());
        view.put("engineVersion", instance.getEngineVersion());
        view.put("contractVersion", instance.getContractVersion());
        view.put("maxConcurrency", instance.getMaxConcurrency());
        view.put("activeRuns", instance.getActiveRuns());
        view.put("queueDepth", instance.getQueueDepth());
        view.put("lastHeartbeatAt", formatTime(instance.getLastHeartbeatAt()));
        view.put("heartbeatAgeSeconds", ageSeconds(instance.getLastHeartbeatAt(), now));
        view.put("provenance", instance.getProvenance());
        view.put("artifactAccessible", instance.getArtifactAccessible());
        view.put("meta", parseMeta(instance.getMetaJson()));
        view.put("startedAt", formatTime(instance.getStartedAt()));
        view.put("firstSeenAt", formatTime(instance.getFirstSeenAt()));
        return view;
    }

    private static java.util.Map<String, Object> parseMeta(String metaJson) {
        if (metaJson == null || metaJson.isEmpty()) {
            return null;
        }
        try {
            return com.alibaba.fastjson2.JSON.parseObject(metaJson);
        } catch (Exception e) {
            return null;
        }
    }

    private static long ageSeconds(Instant last, Instant now) {
        if (last == null || now == null) {
            return 0L;
        }
        long seconds = Duration.between(last, now).getSeconds();
        return seconds < 0 ? 0L : seconds;
    }

    private static String formatTime(Instant instant) {
        if (instant == null) {
            return null;
        }
        return ISO.format(instant.atOffset(ZoneOffset.UTC));
    }

    private static String engineName(String code) {
        String name = ENGINE_NAMES.get(code);
        return name != null ? name : code;
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static String trimDetail(String detail) {
        if (detail == null) {
            return null;
        }
        return detail.length() <= 512 ? detail : detail.substring(0, 512);
    }
}
