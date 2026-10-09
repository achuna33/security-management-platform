package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AuditChainVerdictRepository extends JpaRepository<AuditChainVerdictEntity, Long> {

    /** 同链多轮判定按写入序取全部（读取侧取最新）。 */
    List<AuditChainVerdictEntity> findByChainEntityIdOrderByIdAsc(Long chainEntityId);

    List<AuditChainVerdictEntity> findByChainIdOrderByIdAsc(String chainId);

    /** 黑板摘要（TODO-095）：链级判定分布计数。 */
    @org.springframework.data.jpa.repository.Query(
            "select v.verdict as verdict, count(v) as total from AuditChainVerdictEntity v group by v.verdict")
    java.util.List<VerdictCount> countByVerdict();

    /** countByVerdict 投影行。 */
    interface VerdictCount {
        String getVerdict();

        Long getTotal();
    }
}
