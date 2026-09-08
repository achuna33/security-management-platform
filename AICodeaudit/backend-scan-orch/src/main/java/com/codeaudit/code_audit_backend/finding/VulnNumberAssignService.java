package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;

@Service
@RequiredArgsConstructor
public class VulnNumberAssignService {

    private final ProjectFindingRepository projectFindingRepository;

    public ProjectFinding ensureAssigned(ProjectFinding finding) {
        if (finding == null || finding.getId() == null) {
            return finding;
        }
        if (StringUtils.hasText(finding.getVulnNo())) {
            return finding;
        }
        finding.setVulnNo(VulnNumberGenerator.format(finding.getKind(), finding.getId()));
        return projectFindingRepository.save(finding);
    }

    @Transactional
    public int backfillProject(Long projectId) {
        int count = 0;
        for (ProjectFinding finding : projectFindingRepository.findByProject_Id(projectId)) {
            if (!StringUtils.hasText(finding.getVulnNo())) {
                ensureAssigned(finding);
                count++;
            }
        }
        return count;
    }
}
