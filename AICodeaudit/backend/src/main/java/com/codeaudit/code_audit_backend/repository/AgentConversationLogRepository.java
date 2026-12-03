package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface AgentConversationLogRepository extends JpaRepository<AgentConversationLogEntity, Long> {

    List<AgentConversationLogEntity> findByDefectIdOrderByTurnNumberAscIdAsc(Long defectId);

    List<AgentConversationLogEntity> findBySessionIdOrderByTurnNumberAscIdAsc(String sessionId);

    List<AgentConversationLogEntity> findTop50ByProjectIdOrderByCreatedAtDesc(Long projectId);

    /** v2：按运行分组查询（重审不混排）。 */
    List<AgentConversationLogEntity> findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(
            Long defectId, String runId);

    /** v2：运行内增量游标（afterId 之后的消息，id 升序）。 */
    List<AgentConversationLogEntity> findByDefectIdAndRunIdAndIdGreaterThanOrderByTurnNumberAscIdAsc(
            Long defectId, String runId, Long afterId);

    /** v2：最新一条消息所在运行（run_id 可能为 null——v1 存量数据）。 */
    AgentConversationLogEntity findTopByDefectIdOrderByIdDesc(Long defectId);

    /** v2：该缺陷全部对话运行元数据（run 聚合，时间倒序）。 */
    @Query("select e.runId, count(e), max(e.turnNumber), "
            + "sum(case when e.promptTokens is not null then e.promptTokens else 0 end), "
            + "sum(case when e.completionTokens is not null then e.completionTokens else 0 end), "
            + "min(e.createdAt) "
            + "from AgentConversationLogEntity e "
            + "where e.defectId = :defectId and e.runId is not null "
            + "group by e.runId order by max(e.id) desc")
    List<Object[]> aggregateRunsByDefect(@Param("defectId") Long defectId);

    // ===== Token 用量统计（TODO-124）：仅统计 role='assistant' 行——token/模型/时延只在该角色消息上有值 =====

    /** 时间范围内按场景聚合总量（audit=defectId 非空；chat_or_report=defectId 空）。 */
    @Query("select case when e.defectId is null then 'chat_or_report' else 'audit' end, count(e), "
            + "coalesce(sum(e.promptTokens), 0), coalesce(sum(e.completionTokens), 0), "
            + "coalesce(sum(e.durationMs), 0) "
            + "from AgentConversationLogEntity e "
            + "where e.role = 'assistant' and e.createdAt >= :from and e.createdAt < :to "
            + "group by case when e.defectId is null then 'chat_or_report' else 'audit' end")
    List<Object[]> aggregateTokenUsageByScene(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /**
     * 时间范围内 assistant 行的时间与 token 数（逐行返回，不聚合）。
     * 按日分桶由调用方按服务器本地日做（见 TokenUsageController）：库内时间实际按 UTC 存，
     * 在 SQL 里用 DATE() 分组得到的是 UTC 日，与本地日期标签对不上。
     */
    @Query("select e.createdAt, e.promptTokens, e.completionTokens "
            + "from AgentConversationLogEntity e "
            + "where e.role = 'assistant' and e.createdAt >= :from and e.createdAt < :to")
    List<Object[]> listAssistantUsage(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 时间范围内按模型聚合。 */
    @Query("select e.model, count(e), "
            + "coalesce(sum(e.promptTokens), 0), coalesce(sum(e.completionTokens), 0), "
            + "coalesce(sum(e.durationMs), 0) "
            + "from AgentConversationLogEntity e "
            + "where e.role = 'assistant' and e.createdAt >= :from and e.createdAt < :to "
            + "group by e.model")
    List<Object[]> aggregateTokenUsageByModel(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);

    /** 时间范围内按项目聚合（projectId 可能为 null——无项目归因的调用单列）。 */
    @Query("select e.projectId, count(e), "
            + "coalesce(sum(e.promptTokens), 0), coalesce(sum(e.completionTokens), 0) "
            + "from AgentConversationLogEntity e "
            + "where e.role = 'assistant' and e.createdAt >= :from and e.createdAt < :to "
            + "group by e.projectId")
    List<Object[]> aggregateTokenUsageByProject(@Param("from") LocalDateTime from, @Param("to") LocalDateTime to);
}
