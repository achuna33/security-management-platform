package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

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
}
