package com.codeaudit.code_audit_backend.scan;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.lang.management.ManagementFactory;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * 实例注册与启动恢复互斥（多实例互杀整治）：
 * 1. 每个实例启动时注册 instance:* 存活租约（TTL 内视为集群存活成员）；
 * 2. 启动恢复（ScanTaskRecoveryRunner）须先抢 recovery:scan-task 互斥锁——
 *    任一实例启动不再无条件把全库 running 任务置 failed（滚动发布互杀根因）。
 * 崩溃安全：租约靠过期时间判定，持锁实例崩溃后 TTL 到期自动可被抢占。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class InstanceRegistryService {

    private static final String INSTANCE_KEY_PREFIX = "instance:";
    private static final String SCAN_RECOVERY_LOCK = "recovery:scan-task";

    private final LeaderLeaseRepository leaseRepository;

    @Value("${scan.instance-lease-ttl-seconds:600}")
    private long instanceLeaseTtlSeconds;

    private String instanceId;

    @PostConstruct
    void initInstanceId() {
        String host;
        try {
            host = java.net.InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            host = "unknown-host";
        }
        String pid = ManagementFactory.getRuntimeMXBean().getName();
        this.instanceId = host + "-" + pid + "-"
                + UUID.randomUUID().toString().substring(0, 8);
        log.info("[实例注册] instanceId={} leaseTtlSeconds={}", instanceId, instanceLeaseTtlSeconds);
    }

    public String instanceId() {
        return instanceId;
    }

    /** 注册本实例存活租约（启动调用；重复调用为续期）。 */
    public void registerAlive() {
        LocalDateTime now = LocalDateTime.now();
        leaseRepository.upsertLease(INSTANCE_KEY_PREFIX + instanceId, instanceId,
                now, now.plusSeconds(instanceLeaseTtlSeconds));
    }

    /** 集群中是否还有其他存活实例（未过期 instance:* 租约且非本实例）。 */
    public boolean hasAliveOthers() {
        return leaseRepository.countAliveOthers(INSTANCE_KEY_PREFIX + "%",
                LocalDateTime.now(), instanceId) > 0;
    }

    /**
     * 尝试获取启动恢复互斥锁。
     * 返回 false = 其他实例持有未过期锁（其启动恢复已执行/在执行）→ 调用方必须跳过恢复。
     */
    public boolean tryAcquireScanRecoveryLock() {
        LocalDateTime now = LocalDateTime.now();
        String lockKey = SCAN_RECOVERY_LOCK;
        leaseRepository.upsertLease(lockKey, instanceId, now, now.plusSeconds(instanceLeaseTtlSeconds));
        // upsert 后校验归属：他人持锁未过期时 holder 不是本实例
        List<LeaderLease> leases = leaseRepository.findByLockKeyIn(
                java.util.Collections.singletonList(lockKey));
        boolean acquired = leases.stream()
                .anyMatch(l -> instanceId.equals(l.getHolderInstanceId())
                        && l.getExpiresAt() != null && l.getExpiresAt().isAfter(now));
        if (acquired) {
            log.info("[实例注册] 已获取启动恢复锁 instanceId={}", instanceId);
        } else {
            log.warn("[实例注册] 启动恢复锁被其他实例持有，跳过本实例的恢复动作 instanceId={}", instanceId);
        }
        return acquired;
    }
}
