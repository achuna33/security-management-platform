package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingEvidence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface FindingEvidenceRepository extends JpaRepository<FindingEvidence, Long> {

    List<FindingEvidence> findByAnalysisRunIdOrderByIdAsc(String analysisRunId);

    List<FindingEvidence> findByProjectIdAndAnalysisRunIdOrderByIdAsc(Long projectId, String analysisRunId);

    /** 链回填用：项目全量证据行（按 id 升序稳定遍历）。 */
    List<FindingEvidence> findByProjectIdOrderByIdAsc(Long projectId);

    List<FindingEvidence> findByProjectIdAndAnalysisRunIdAndProofStatusOrderByIdAsc(
            Long projectId, String analysisRunId, String proofStatus);

    List<FindingEvidence> findByVulnerabilityIdOrderByIdAsc(Long vulnerabilityId);

    List<FindingEvidence> findByProjectIdAndVulnerabilityIdOrderByIdAsc(Long projectId, Long vulnerabilityId);

    Optional<FindingEvidence> findByProjectIdAndId(Long projectId, Long id);

    Optional<FindingEvidence> findFirstByVulnerabilityIdOrderByIdDesc(Long vulnerabilityId);

    List<FindingEvidence> findByAnalysisRunIdAndProofStatusOrderByIdAsc(String analysisRunId, String proofStatus);

    List<FindingEvidence> findByProjectIdAndProofStatusOrderByIdAsc(Long projectId, String proofStatus);

    Optional<FindingEvidence> findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
            String analysisRunId, String findingFingerprint, String engine);

    Optional<FindingEvidence> findFirstByVulnNoOrderByIdDesc(String vulnNo);

    Optional<FindingEvidence> findFirstByProjectIdAndFindingFingerprintOrderByIdDesc(
            Long projectId, String findingFingerprint);

    List<FindingEvidence> findTop20ByProjectIdAndEvidenceJsonContainingOrderByIdDesc(
            Long projectId, String keyword);

    /** 列表页批量取证据：按 id 倒序，调用方按 vulnerabilityId 取首条即最新。 */
    List<FindingEvidence> findByVulnerabilityIdInOrderByIdDesc(Collection<Long> vulnerabilityIds);

    /** 证据包含请求包/调用链等敏感内容，项目删除时必须一并删除。 */
    @Modifying
    @Transactional
    @Query("delete from FindingEvidence e where e.projectId = :projectId")
    int deleteByProjectId(@Param("projectId") Long projectId);
}
