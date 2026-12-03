package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AlertRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

public interface AlertRecordRepository extends JpaRepository<AlertRecord, Long> {

    List<AlertRecord> findByStatusOrderByFirstTriggeredAtDesc(String status);

    List<AlertRecord> findTop200ByOrderByFirstTriggeredAtDesc();

    long countByStatus(String status);

    /** 某规则下、指定状态、首次触发早于 cutoff 的记录（一次性信号过期用）。 */
    List<AlertRecord> findByRuleKeyAndStatusAndFirstTriggeredAtBefore(String ruleKey, String status, Instant cutoff);

    /**
     * 条件置 RESOLVED：仅当仍为 FIRING 时生效（影响行数 0 表示已被并发方解决），
     * 与 EngineInstanceRepository.markOfflineIfStillOnlineAndStale 同款幂等模式。
     */
    @Modifying
    @Transactional
    @Query("update AlertRecord a set a.status = 'RESOLVED', a.resolvedAt = :now, a.updatedAt = :now "
            + "where a.id = :id and a.status = 'FIRING'")
    int markResolvedIfStillFiring(@Param("id") Long id, @Param("now") Instant now);

    /** firing 期间刷新当前指标值（面板上数值保持活跃，不重发通知）。 */
    @Modifying
    @Transactional
    @Query("update AlertRecord a set a.metricValue = :metricValue, a.thresholdValue = :thresholdValue, "
            + "a.windowSummaryJson = :windowSummaryJson, a.updatedAt = :now where a.id = :id")
    int refreshMetricIfStillFiring(@Param("id") Long id,
                                   @Param("metricValue") Double metricValue,
                                   @Param("thresholdValue") Double thresholdValue,
                                   @Param("windowSummaryJson") String windowSummaryJson,
                                   @Param("now") Instant now);

    @Modifying
    @Transactional
    @Query("update AlertRecord a set a.lastNotifiedAt = :now, a.updatedAt = :now where a.id = :id")
    int updateLastNotifiedAt(@Param("id") Long id, @Param("now") Instant now);

    @Modifying
    @Transactional
    @Query("delete from AlertRecord a where a.resolvedAt is not null and a.resolvedAt < :cutoff")
    int deleteResolvedBefore(@Param("cutoff") Instant cutoff);
}
