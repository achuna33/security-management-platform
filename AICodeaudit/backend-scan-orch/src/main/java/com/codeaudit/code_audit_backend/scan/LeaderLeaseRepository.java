package com.codeaudit.code_audit_backend.scan;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

public interface LeaderLeaseRepository extends JpaRepository<LeaderLease, Long> {

    List<LeaderLease> findByLockKeyIn(List<String> lockKeys);

    /**
     * 原子获取/续期租约（MySQL INSERT ... ON DUPLICATE KEY UPDATE）：
     * 锁空闲（过期）或本实例已持有时成功；他人持有未过期租约时不动。
     * 返回受影响行数后由调用方 select 校验 holder 归属（并发下双保险）。
     */
    @Modifying
    @Transactional
    @Query(value = "INSERT INTO leader_lease (lock_key, holder_instance_id, acquired_at, expires_at) "
            + "VALUES (:lockKey, :instanceId, :now, :expiry) "
            + "ON DUPLICATE KEY UPDATE "
            + " holder_instance_id = IF(expires_at <= :now OR holder_instance_id = :instanceId, "
            + "     VALUES(holder_instance_id), holder_instance_id), "
            + " acquired_at = IF(holder_instance_id = VALUES(holder_instance_id), VALUES(acquired_at), acquired_at), "
            + " expires_at = IF(holder_instance_id = VALUES(holder_instance_id), VALUES(expires_at), expires_at)",
            nativeQuery = true)
    int upsertLease(@Param("lockKey") String lockKey,
                    @Param("instanceId") String instanceId,
                    @Param("now") LocalDateTime now,
                    @Param("expiry") LocalDateTime expiry);

    /** 未过期的指定前缀租约（排除自身实例）——多实例存活判定。 */
    @Query("select count(l) from LeaderLease l "
            + "where l.lockKey like :prefix and l.expiresAt > :now and l.holderInstanceId <> :instanceId")
    long countAliveOthers(@Param("prefix") String prefix,
                          @Param("now") LocalDateTime now,
                          @Param("instanceId") String instanceId);
}
