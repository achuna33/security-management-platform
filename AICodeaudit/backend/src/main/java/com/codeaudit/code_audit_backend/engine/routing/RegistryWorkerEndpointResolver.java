package com.codeaudit.code_audit_backend.engine.routing;

import com.codeaudit.code_audit_backend.analysis.worker.WorkerEndpointResolver;
import com.codeaudit.code_audit_backend.engine.EngineInstanceStore;
import com.codeaudit.code_audit_backend.engine.EngineRegistryProperties;
import com.codeaudit.code_audit_backend.model.EngineInstance;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 注册表驱动的派发 endpoint 解析（@Primary 覆盖 scan-orch 的静态默认实现）。
 *
 * <p>调度语义——<b>每引擎粘性引脚</b>：选中实例后在其实例健康期间始终返回同一 URL
 * （提交+轮询+取消+日志必须落在同一实例），仅在引脚实例不可路由时重新选择。负载
 * 依据心跳上报的 activeRuns/queueDepth，最小者优先。
 *
 * <p>信任红线（ADR-8）：仅路由 provenance=INSTALL_COMMAND（安装命令接入、心跳带
 * 实例密钥）且 artifactAccessible 非 false（共享制品目录可达）的 ONLINE 实例；
 * 无可用实例回落静态配置 endpoint。
 */
@Component
@Primary
public class RegistryWorkerEndpointResolver implements WorkerEndpointResolver {

    private static final Logger log = LoggerFactory.getLogger(RegistryWorkerEndpointResolver.class);

    private final EngineInstanceStore instanceStore;
    private final EngineRoutingProperties routingProperties;
    private final EngineRegistryProperties registryProperties;
    private final Clock clock;
    private final ConcurrentHashMap<String, String> pinnedByUrl = new ConcurrentHashMap<String, String>();

    /** 生产构造器：双构造器场景需显式标注，避免 Spring 回退默认构造器。 */
    @Autowired
    public RegistryWorkerEndpointResolver(EngineInstanceStore instanceStore,
                                          EngineRoutingProperties routingProperties,
                                          EngineRegistryProperties registryProperties) {
        this(instanceStore, routingProperties, registryProperties, Clock.systemUTC());
    }

    public RegistryWorkerEndpointResolver(EngineInstanceStore instanceStore,
                                          EngineRoutingProperties routingProperties,
                                          EngineRegistryProperties registryProperties,
                                          Clock clock) {
        this.instanceStore = instanceStore;
        this.routingProperties = routingProperties;
        this.registryProperties = registryProperties;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Override
    public String resolve(String engineCode, String staticEndpoint) {
        if (!StringUtils.hasText(staticEndpoint)) {
            return staticEndpoint;
        }
        String code = engineCode == null ? "" : engineCode.trim().toUpperCase();
        if (!routingProperties.isRegistryRouting(code)) {
            pinnedByUrl.remove(code);
            return staticEndpoint;
        }
        Instant now = clock.instant();
        String pinned = pinnedByUrl.get(code);
        if (StringUtils.hasText(pinned) && isRoutable(findByUrl(code, pinned), now)) {
            return pinned;
        }
        EngineInstance best = selectBest(code, now);
        if (best == null) {
            if (pinned != null) {
                pinnedByUrl.remove(code);
                log.warn("engine routing: pinned instance unavailable for {}, reselect failed, fallback static {}",
                        code, staticEndpoint);
            } else {
                log.debug("engine routing: no routable instance for {}, fallback static {}", code, staticEndpoint);
            }
            return staticEndpoint;
        }
        if (!best.getAdvertisedUrl().equals(pinned)) {
            log.info("engine routing: {} -> {} (instance={} load={}/{})", code, best.getAdvertisedUrl(),
                    best.getInstanceKey(), nullToZero(best.getActiveRuns()), nullToZero(best.getMaxConcurrency()));
        }
        pinnedByUrl.put(code, best.getAdvertisedUrl());
        return best.getAdvertisedUrl();
    }

    private EngineInstance selectBest(String code, Instant now) {
        EngineInstance best = null;
        for (EngineInstance instance : instanceStore.findAll()) {
            if (!isRoutable(instance, now) || !code.equals(instance.getEngineCode())) {
                continue;
            }
            if (best == null || loadScore(best) > loadScore(instance)) {
                best = instance;
            }
        }
        return best;
    }

    private EngineInstance findByUrl(String code, String advertisedUrl) {
        for (EngineInstance instance : instanceStore.findAll()) {
            if (code.equals(instance.getEngineCode()) && advertisedUrl.equals(instance.getAdvertisedUrl())) {
                return instance;
            }
        }
        return null;
    }

    private boolean isRoutable(EngineInstance instance, Instant now) {
        if (instance == null) {
            return false;
        }
        if (!EngineInstance.STATUS_ONLINE.equals(instance.getStatus())) {
            return false;
        }
        if (!EngineInstance.PROVENANCE_INSTALL.equals(instance.getProvenance())) {
            return false;
        }
        if (Boolean.FALSE.equals(instance.getArtifactAccessible())) {
            return false;
        }
        if (!StringUtils.hasText(instance.getAdvertisedUrl())) {
            return false;
        }
        return isHeartbeatFresh(instance, now);
    }

    private boolean isHeartbeatFresh(EngineInstance instance, Instant now) {
        if (instance.getLastHeartbeatAt() == null) {
            return false;
        }
        // 判活窗口取 2 倍离线阈值 + 一次 sweep 间隔，容忍 sweep 周期抖动
        long freshMillis = (2L * Math.max(1, registryProperties.getOfflineThresholdSeconds())
                + Math.max(1, registryProperties.getSweepIntervalSeconds())) * 1000L;
        return Duration.between(instance.getLastHeartbeatAt(), now).toMillis() <= freshMillis;
    }

    private static long loadScore(EngineInstance instance) {
        // activeRuns 权重高于 queueDepth；容量归一避免大容量实例被低估
        int active = nullToZero(instance.getActiveRuns());
        int queue = nullToZero(instance.getQueueDepth());
        int capacity = Math.max(1, nullToZero(instance.getMaxConcurrency()));
        return active * 2L * 100 / capacity + queue;
    }

    private static int nullToZero(Integer value) {
        return value == null ? 0 : value.intValue();
    }
}
