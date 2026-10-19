package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface AuditChainRepository extends JpaRepository<AuditChainEntity, Long> {

    List<AuditChainEntity> findByVulnerabilityIdOrderByIdAsc(Long vulnerabilityId);

    List<AuditChainEntity> findByProjectIdAndVulnerabilityIdOrderByIdAsc(Long projectId, Long vulnerabilityId);

    /** TODO-095 项目黑板总览：项目全部链（含未处置）。 */
    List<AuditChainEntity> findByProjectIdOrderByIdAsc(Long projectId);

    List<AuditChainEntity> findByFindingEvidenceIdOrderByIdAsc(Long findingEvidenceId);

    /** 全局链身份查询（S2/S5 循环内去重：新发现是否已知链）。 */
    List<AuditChainEntity> findByChainIdOrderByIdAsc(String chainId);

    Optional<AuditChainEntity> findByVulnerabilityIdAndChainId(Long vulnerabilityId, String chainId);

    Optional<AuditChainEntity> findByFindingEvidenceIdAndChainId(Long findingEvidenceId, String chainId);

    List<AuditChainEntity> findByEqClassKeyOrderByIdAsc(String eqClassKey);

    /** P2/TODO-147：批量定位——一次取回本证据作用域内一组 chainId 的现存链（落库 N+1 消除）。 */
    List<AuditChainEntity> findByFindingEvidenceIdAndChainIdIn(Long findingEvidenceId,
                                                               Collection<String> chainIds);

    /** P2/TODO-147：批量定位——漏洞作用域版本。 */
    List<AuditChainEntity> findByVulnerabilityIdAndChainIdIn(Long vulnerabilityId,
                                                             Collection<String> chainIds);

    /**
     * TODO-150 P0 项目黑板总览：项目全部链的轻量投影（窄列构造器表达式，不加载
     * coverage/back_edges 等 JSON 大列）——聚合组装按链 id 升序分批消费，消除逐链 N+1。
     */
    @org.springframework.data.jpa.repository.Query(
            "select new com.codeaudit.code_audit_backend.repository.projection.ChainLightRow("
                    + "c.id, c.chainId, c.vulnerabilityId, c.sinkFile, c.sinkMethod) "
                    + "from AuditChainEntity c where c.projectId = ?1 order by c.id asc")
    List<com.codeaudit.code_audit_backend.repository.projection.ChainLightRow> findLightByProjectId(Long projectId);
}
