package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.dto.LicenseStatusDTO;
import com.codeaudit.code_audit_backend.entity.SystemLicenseEntity;
import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import com.codeaudit.code_audit_backend.repository.SystemLicenseRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Optional;

@Service
public class LicenseService {

    private final SystemLicenseRepository repository;
    private final LicenseVerifier verifier;
    private final LicenseStateHolder stateHolder;
    private final LicenseProperties properties;

    public LicenseService(SystemLicenseRepository repository,
                          LicenseVerifier verifier,
                          LicenseStateHolder stateHolder,
                          LicenseProperties properties) {
        this.repository = repository;
        this.verifier = verifier;
        this.stateHolder = stateHolder;
        this.properties = properties;
    }

    public boolean isCurrentlyValid() {
        return stateHolder.isValid();
    }

    public LicenseStatusDTO getStatus() {
        LicenseRuntimeState state = stateHolder.getState();
        LicenseStatusDTO dto = new LicenseStatusDTO();
        dto.setValid(state.isValid());
        if (!state.isValid()) {
            dto.setReason(state.getReason() != null ? state.getReason().name() : LicenseInvalidReason.NOT_INSTALLED.name());
            dto.setMessage(state.getMessage());
            return dto;
        }
        LicensePayload p = state.getPayload();
        dto.setCustomer(p.getCustomer());
        dto.setLicenseId(p.getLicenseId());
        dto.setExpiresAt(p.getExpiresAt());
        dto.setDaysRemaining(computeDaysRemaining(p.getExpiresAt()));
        return dto;
    }

    @Transactional
    public LicenseVerifyResult installLicense(String rawContent, String uploadedBy) {
        String trimmed = rawContent == null ? "" : rawContent.trim();
        LicenseVerifyResult result = verifier.verifyRawContent(trimmed);
        if (!result.isValid()) {
            return result;
        }
        String hash = verifier.contentHash(trimmed);
        Instant now = Instant.now();
        repository.revokeAllActive();

        SystemLicenseEntity entity = new SystemLicenseEntity();
        LicensePayload payload = result.getPayload();
        entity.setLicenseId(payload.getLicenseId());
        entity.setCustomer(payload.getCustomer());
        entity.setIssuedAt(payload.getIssuedAt());
        entity.setExpiresAt(payload.getExpiresAt());
        entity.setRawContent(trimmed);
        entity.setContentHash(hash);
        entity.setLastValidatedAt(Date.from(now));
        entity.setStatus("ACTIVE");
        entity.setUploadedBy(uploadedBy);
        repository.save(entity);

        stateHolder.updateFromVerification(result, hash, now);
        return result;
    }

    @Transactional
    public void revokeCurrent() {
        repository.revokeAllActive();
        stateHolder.markRevoked();
    }

    public void loadAndValidateFromDatabase() {
        Optional<SystemLicenseEntity> active = repository.findFirstByStatusOrderByUploadedAtDescIdDesc("ACTIVE");
        if (!active.isPresent()) {
            stateHolder.updateFromVerification(
                    LicenseVerifyResult.fail(LicenseInvalidReason.NOT_INSTALLED, "No license installed"),
                    null, null);
            return;
        }
        revalidateEntity(active.get());
    }

    public void revalidateCurrent() {
        Optional<SystemLicenseEntity> active = repository.findFirstByStatusOrderByUploadedAtDescIdDesc("ACTIVE");
        if (!active.isPresent()) {
            stateHolder.updateFromVerification(
                    LicenseVerifyResult.fail(LicenseInvalidReason.NOT_INSTALLED, "No license installed"),
                    null, null);
            return;
        }
        revalidateEntity(active.get());
    }

    private void revalidateEntity(SystemLicenseEntity entity) {
        String raw = entity.getRawContent();
        String expectedHash = verifier.contentHash(raw);
        if (entity.getContentHash() == null || !entity.getContentHash().equals(expectedHash)) {
            stateHolder.updateFromVerification(
                    LicenseVerifyResult.fail(LicenseInvalidReason.CONTENT_TAMPERED, "License content hash mismatch"),
                    null, null);
            return;
        }
        Instant now = Instant.now();
        if (entity.getLastValidatedAt() != null) {
            Instant last = entity.getLastValidatedAt().toInstant();
            long toleranceMs = properties.getClockRollbackToleranceMs();
            if (now.plusMillis(toleranceMs).isBefore(last)) {
                stateHolder.updateFromVerification(
                        LicenseVerifyResult.fail(LicenseInvalidReason.CLOCK_ROLLBACK, "System clock rolled back"),
                        null, null);
                return;
            }
        }

        LicenseVerifyResult result = verifier.verifyRawContent(raw);
        if (result.isValid()) {
            entity.setLastValidatedAt(Date.from(now));
            repository.save(entity);
            stateHolder.updateFromVerification(result, expectedHash, now);
        } else {
            stateHolder.updateFromVerification(result, expectedHash, now);
        }
    }

    private static Long computeDaysRemaining(String expiresAt) {
        try {
            Instant exp = Instant.parse(expiresAt);
            long days = ChronoUnit.DAYS.between(Instant.now(), exp);
            return days < 0 ? 0L : days;
        } catch (Exception e) {
            return null;
        }
    }
}
