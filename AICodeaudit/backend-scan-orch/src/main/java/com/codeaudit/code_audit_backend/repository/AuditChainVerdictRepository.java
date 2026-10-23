package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;

@Repository
public interface AuditChainVerdictRepository extends JpaRepository<AuditChainVerdictEntity, Long> {

    /** 同链多轮判定按写入序取全部（读取侧取最新）。 */
    List<AuditChainVerdictEntity> findByChainEntityIdOrderByIdAsc(Long chainEntityId);

    List<AuditChainVerdictEntity> findByChainIdOrderByIdAsc(String chainId);

    /** TODO-150 P0 项目黑板总览：链实体 id 集合批量取判定（id 升序，同链后写覆盖先写即最新）。 */
    List<AuditChainVerdictEntity> findByChainEntityIdInOrderByIdAsc(Collection<Long> chainEntityIds);

    /**
     * TODO-152 P0 项目黑板：项目全部链的判定一次取回（链子查询半连接，判定表千行级，
     * 替代逐批 IN(5000)）。id 升序同链后写覆盖先写即最新，语义与原逐批归并一致。
     */
    @org.springframework.data.jpa.repository.Query(
            "select v from AuditChainVerdictEntity v where v.chainEntityId in "
                    + "(select c.id from AuditChainEntity c where c.projectId = ?1) order by v.id asc")
    List<AuditChainVerdictEntity> findByProjectChainsOrderByIdAsc(Long projectId);

    /** TODO-152 P0 黑板图缓存签名探针：全局最新判定 id（判定写入即刻失效缓存；跨项目
        过失效仅多一次重算，可接受）。空表返回 null。 */
    @org.springframework.data.jpa.repository.Query(
            "select max(v.id) from AuditChainVerdictEntity v")
    Long maxVerdictId();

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
