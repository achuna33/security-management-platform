package com.codeaudit.code_audit_backend.agent.record;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.annotation.Transactional;
import java.util.Collection;
import java.util.List;

public interface AgentExecutionEventRepository extends JpaRepository<AgentExecutionEvent, Long> {
    Page<AgentExecutionEvent> findByRunIdAndProjectId(String runId, Long projectId, Pageable pageable);
    Page<AgentExecutionEvent> findByRunIdAndProjectIdAndEventType(
            String runId, Long projectId, String eventType, Pageable pageable);
    List<AgentExecutionEvent> findByRunIdOrderByIdAsc(String runId);

    @Query("select distinct e.runId from AgentExecutionEvent e where e.runId in :runIds")
    List<String> findRecordedRunIds(@Param("runIds") Collection<String> runIds);
    @Query("select e.runId, e.model from AgentExecutionEvent e where e.runId in :runIds and e.model is not null "
            + "and not exists (select newer.id from AgentExecutionEvent newer where newer.runId = e.runId "
            + "and newer.model is not null and newer.id > e.id)")
    List<Object[]> findRunModels(@Param("runIds") Collection<String> runIds);

    /** Agent 事件可能包含模型输入/输出，随项目删除时清理。 */
    @Modifying
    @Transactional
    @Query("delete from AgentExecutionEvent e where e.projectId = :projectId")
    int deleteByProjectId(@Param("projectId") Long projectId);
}
