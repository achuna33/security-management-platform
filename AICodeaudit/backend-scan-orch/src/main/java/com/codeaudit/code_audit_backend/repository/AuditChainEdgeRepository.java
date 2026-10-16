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
}
