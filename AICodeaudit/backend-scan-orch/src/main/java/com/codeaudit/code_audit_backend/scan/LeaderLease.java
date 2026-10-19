package com.codeaudit.code_audit_backend.scan;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 多实例租约（M2 前置·多实例互杀整治）：
 * - lock_key = "instance:{instanceId}"：实例存活心跳（启动注册，TTL 内视为存活）
 * - lock_key = "recovery:scan-task"：启动恢复互斥锁（同一时刻仅一个实例执行遗留任务恢复）
 * 租约靠过期时间判定活性；持锁者崩溃后租约超时自动可被抢占（无需显式释放）。
 */
@Data
@Entity
@Table(name = "leader_lease")
public class LeaderLease {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 租约键（全局唯一）：instance:* / recovery:* */
    @Column(name = "lock_key", nullable = false, length = 128, unique = true)
    private String lockKey;

    /** 持有者实例标识（hostname+pid+随机后缀） */
    @Column(name = "holder_instance_id", nullable = false, length = 128)
    private String holderInstanceId;

    @Column(name = "acquired_at", nullable = false)
    private LocalDateTime acquiredAt;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;
}
