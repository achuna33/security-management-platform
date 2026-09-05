package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingEvidence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface FindingEvidenceRepository extends JpaRepository<FindingEvidence, Long> {

    List<FindingEvidence> findByAnalysisRunIdOrderByIdAsc(String analysisRunId);

    List<FindingEvidence> findByVulnerabilityIdOrderByIdAsc(Long vulnerabilityId);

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
}
