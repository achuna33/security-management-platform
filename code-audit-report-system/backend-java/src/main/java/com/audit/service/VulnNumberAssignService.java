package com.audit.service;

import com.audit.integration.sast.VulnNumberGenerator;
import com.audit.model.Vulnerability;
import com.audit.repository.VulnerabilityRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Locale;

@Service
public class VulnNumberAssignService {

    private final VulnerabilityRepository vulnerabilityRepository;

    public VulnNumberAssignService(VulnerabilityRepository vulnerabilityRepository) {
        this.vulnerabilityRepository = vulnerabilityRepository;
    }

    /**
     * Preserve valid platform numbers. Legacy/free-form values are kept as external
     * tickets so the official vuln_no can be generated from the saved row id.
     */
    public void normalizeIncomingNumber(Vulnerability vulnerability) {
        if (vulnerability == null || !StringUtils.hasText(vulnerability.getVulnNo())) {
            return;
        }
        String candidate = vulnerability.getVulnNo().trim();
        if (VulnNumberGenerator.isValid(candidate)) {
            vulnerability.setVulnNo(candidate);
            return;
        }
        if (!StringUtils.hasText(vulnerability.getExternalTicketId())) {
            vulnerability.setExternalTicketId(candidate);
        }
        vulnerability.setVulnNo(null);
    }

    public Vulnerability ensureAssigned(Vulnerability vulnerability) {
        if (vulnerability == null || vulnerability.getId() == null) {
            return vulnerability;
        }
        if (StringUtils.hasText(vulnerability.getVulnNo())) {
            String candidate = vulnerability.getVulnNo().trim();
            if (VulnNumberGenerator.isValid(candidate)) {
                vulnerability.setVulnNo(candidate);
                return vulnerability;
            }
            vulnerability.setVulnNo(null);
        }
        vulnerability.setVulnNo(VulnNumberGenerator.format(resolveKind(vulnerability), vulnerability.getId()));
        return vulnerabilityRepository.save(vulnerability);
    }

    @Transactional
    public int backfillMissingVulnNos() {
        List<Vulnerability> missing = vulnerabilityRepository.findMissingVulnNoForBackfill();
        int updated = 0;
        for (Vulnerability vulnerability : missing) {
            if (vulnerability.getId() == null) {
                continue;
            }
            ensureAssigned(vulnerability);
            updated++;
        }
        return updated;
    }

    private String resolveKind(Vulnerability vulnerability) {
        String source = vulnerability.getSourceScanner();
        if (!StringUtils.hasText(source)) {
            return VulnNumberGenerator.KIND_MANUAL;
        }
        String normalized = source.trim().toUpperCase(Locale.ROOT);
        if (normalized.contains("SCA")) {
            return VulnNumberGenerator.KIND_SCA;
        }
        if (normalized.contains("SAST") || normalized.contains("AICODEAUDIT")) {
            return VulnNumberGenerator.KIND_SAST;
        }
        return VulnNumberGenerator.KIND_MANUAL;
    }
}
