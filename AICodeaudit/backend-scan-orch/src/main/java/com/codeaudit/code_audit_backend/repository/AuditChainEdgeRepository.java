package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainEdgeEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;

@Repository
public interface AuditChainEdgeRepository extends JpaRepository<AuditChainEdgeEntity, Long> {

    List<AuditChainEdgeEntity> findByChainEntityIdOrderBySeqAsc(Long chainEntityId);

    @Modifying
    @Transactional
    void deleteByChainEntityId(Long chainEntityId);

    /** P2/TODO-147：批量预载一组链的现存边（冲突证据比较用，一次查询）。 */
    List<AuditChainEdgeEntity> findByChainEntityIdIn(Collection<Long> chainEntityIds);

    /** P2/TODO-147：批量删除重写链的旧边（单条 DELETE ... IN）。 */
    @Modifying
    @Transactional
    void deleteByChainEntityIdIn(Collection<Long> chainEntityIds);

    /**
     * TODO-150 P0 项目黑板总览：链 id 区间窄列投影（from/to JSON + 降级 ref，按链与
     * seq 升序）——分批组装项目叠加 DAG 用，消除逐链 N+1。区间端点取自本项目链 id
     * 切片的边界，区间内混入的其它项目链行由调用方按链 id 集合过滤。
     */
    @org.springframework.data.jpa.repository.Query(
            "select new com.codeaudit.code_audit_backend.repository.projection.EdgeProjectionRow("
                    + "e.chainEntityId, e.seq, e.fromJson, e.toJson, e.fromRef, e.toRef) "
                    + "from AuditChainEdgeEntity e where e.chainEntityId >= ?1 and e.chainEntityId <= ?2 "
                    + "order by e.chainEntityId asc, e.seq asc")
    List<com.codeaudit.code_audit_backend.repository.projection.EdgeProjectionRow> findEdgeProjectionBetween(
            Long fromChainEntityId, Long toChainEntityId);
}
