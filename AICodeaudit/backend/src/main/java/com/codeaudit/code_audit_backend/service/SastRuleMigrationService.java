package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.dto.SastRuleMigrationReport;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

@Service
@RequiredArgsConstructor
public class SastRuleMigrationService {

    private final SastRuleRepository sastRuleRepository;
    private final SastRuleSchemaValidator schemaValidator;

    @Transactional
    public SastRuleMigrationReport migrate(boolean dryRun) {
        List<SastRuleMigrationReport.Item> items = new ArrayList<SastRuleMigrationReport.Item>();
        int migrated = 0;
        int manualAction = 0;
        int disabled = 0;

        for (SastRule rule : sastRuleRepository.findAll()) {
            if (!isJavaRule(rule)) {
                continue;
            }
            String legacyPattern = rule.getPattern();
            boolean enabledBefore = rule.isEnabled();
            SastRuleSchemaValidator.Assessment assessment = schemaValidator.assess(rule);
            boolean changed = wouldChange(rule, assessment);
            boolean disabledForSafety = assessment.getStatus()
                    != SastRuleSchemaValidator.MigrationStatus.MIGRATED && rule.isEnabled();
            boolean enabledAfter = disabledForSafety ? false : enabledBefore;
            String expectedMatchChange = expectedMatchChange(rule, assessment, changed, disabledForSafety);

            if (!dryRun && changed) {
                if (assessment.getStatus() == SastRuleSchemaValidator.MigrationStatus.MIGRATED) {
                    schemaValidator.applyAssessment(rule, assessment);
                    schemaValidator.prepareForWrite(rule);
                } else {
                    rule.setEnabled(false);
                    rule.setRuleSchemaVersion(DefaultSastRuleCatalog.SCHEMA_VERSION);
                    if (assessment.getSourceCodePattern() != null) {
                        rule.setSourceCodePattern(assessment.getSourceCodePattern());
                    }
                }
                sastRuleRepository.save(rule);
            }

            switch (assessment.getStatus()) {
                case MIGRATED:
                    migrated++;
                    break;
                case MANUAL_ACTION:
                    manualAction++;
                    break;
                case DISABLED:
                    disabled++;
                    break;
                default:
                    break;
            }
            items.add(new SastRuleMigrationReport.Item(
                    rule.getId(),
                    rule.getRuleName(),
                    assessment.getStatus().name(),
                    changed,
                    disabledForSafety,
                    enabledBefore,
                    enabledAfter,
                    legacyPattern,
                    assessment.getMethodSinkPattern(),
                    assessment.getSourcePattern(),
                    assessment.getSanitizerPattern(),
                    assessment.getSourceCodePattern(),
                    expectedMatchChange,
                    assessment.getMessage()));
        }
        return new SastRuleMigrationReport(dryRun, items.size(), migrated, manualAction, disabled, items);
    }

    private boolean isJavaRule(SastRule rule) {
        String language = LanguageCodes.normalize(rule != null ? rule.getLanguage() : null);
        return "all".equals(language) || LanguageCodes.isJavaFamily(language);
    }

    private boolean wouldChange(SastRule rule, SastRuleSchemaValidator.Assessment assessment) {
        if (assessment.getStatus() != SastRuleSchemaValidator.MigrationStatus.MIGRATED) {
            return rule.isEnabled()
                    || !Objects.equals(rule.getSourceCodePattern(), assessment.getSourceCodePattern())
                    || !Integer.valueOf(DefaultSastRuleCatalog.SCHEMA_VERSION).equals(rule.getRuleSchemaVersion());
        }
        return !Objects.equals(rule.getMethodSinkPattern(), assessment.getMethodSinkPattern())
                || !Objects.equals(rule.getSourcePattern(), assessment.getSourcePattern())
                || !Objects.equals(rule.getSanitizerPattern(), assessment.getSanitizerPattern())
                || !Objects.equals(rule.getSourceCodePattern(), assessment.getSourceCodePattern())
                || !Objects.equals(rule.getPattern(), assessment.getMethodSinkPattern())
                || !Integer.valueOf(DefaultSastRuleCatalog.SCHEMA_VERSION).equals(rule.getRuleSchemaVersion());
    }

    private String expectedMatchChange(SastRule rule,
                                       SastRuleSchemaValidator.Assessment assessment,
                                       boolean changed,
                                       boolean disabledForSafety) {
        if (!changed) {
            return "NO_MATCH_CHANGE_EXPECTED";
        }
        if (disabledForSafety) {
            return "NO_EXECUTION_AFTER_MIGRATION";
        }
        if (assessment.getStatus() != SastRuleSchemaValidator.MigrationStatus.MIGRATED) {
            return "REMAINS_DISABLED_PENDING_REVIEW";
        }
        if (!Objects.equals(rule.getMethodSinkPattern(), assessment.getMethodSinkPattern())) {
            return "METHOD_SINK_MATCH_SET_CHANGES";
        }
        return "SCHEMA_METADATA_ONLY";
    }
}
