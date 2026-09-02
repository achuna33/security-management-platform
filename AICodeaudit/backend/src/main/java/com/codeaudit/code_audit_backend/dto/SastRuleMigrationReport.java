package com.codeaudit.code_audit_backend.dto;

import java.util.Collections;
import java.util.List;

public final class SastRuleMigrationReport {

    private final boolean dryRun;
    private final int total;
    private final int migrated;
    private final int manualAction;
    private final int disabled;
    private final List<Item> items;

    public SastRuleMigrationReport(boolean dryRun,
                                   int total,
                                   int migrated,
                                   int manualAction,
                                   int disabled,
                                   List<Item> items) {
        this.dryRun = dryRun;
        this.total = total;
        this.migrated = migrated;
        this.manualAction = manualAction;
        this.disabled = disabled;
        this.items = items == null ? Collections.<Item>emptyList() : Collections.unmodifiableList(items);
    }

    public boolean isDryRun() {
        return dryRun;
    }

    public int getTotal() {
        return total;
    }

    public int getMigrated() {
        return migrated;
    }

    public int getManualAction() {
        return manualAction;
    }

    public int getDisabled() {
        return disabled;
    }

    public List<Item> getItems() {
        return items;
    }

    public static final class Item {
        private final Long ruleId;
        private final String ruleName;
        private final String status;
        private final boolean changed;
        private final boolean disabledForSafety;
        private final boolean enabledBefore;
        private final boolean enabledAfter;
        private final String legacyPattern;
        private final String methodSinkPattern;
        private final String sourcePattern;
        private final String sanitizerPattern;
        private final String sourceCodePattern;
        private final String expectedMatchChange;
        private final String message;

        public Item(Long ruleId,
                    String ruleName,
                    String status,
                    boolean changed,
                    boolean disabledForSafety,
                    boolean enabledBefore,
                    boolean enabledAfter,
                    String legacyPattern,
                    String methodSinkPattern,
                    String sourcePattern,
                    String sanitizerPattern,
                    String sourceCodePattern,
                    String expectedMatchChange,
                    String message) {
            this.ruleId = ruleId;
            this.ruleName = ruleName;
            this.status = status;
            this.changed = changed;
            this.disabledForSafety = disabledForSafety;
            this.enabledBefore = enabledBefore;
            this.enabledAfter = enabledAfter;
            this.legacyPattern = legacyPattern;
            this.methodSinkPattern = methodSinkPattern;
            this.sourcePattern = sourcePattern;
            this.sanitizerPattern = sanitizerPattern;
            this.sourceCodePattern = sourceCodePattern;
            this.expectedMatchChange = expectedMatchChange;
            this.message = message;
        }

        public Long getRuleId() {
            return ruleId;
        }

        public String getRuleName() {
            return ruleName;
        }

        public String getStatus() {
            return status;
        }

        public boolean isChanged() {
            return changed;
        }

        public boolean isDisabledForSafety() {
            return disabledForSafety;
        }

        public boolean isEnabledBefore() {
            return enabledBefore;
        }

        public boolean isEnabledAfter() {
            return enabledAfter;
        }

        public String getLegacyPattern() {
            return legacyPattern;
        }

        public String getMethodSinkPattern() {
            return methodSinkPattern;
        }

        public String getSourcePattern() {
            return sourcePattern;
        }

        public String getSanitizerPattern() {
            return sanitizerPattern;
        }

        public String getSourceCodePattern() {
            return sourceCodePattern;
        }

        public String getExpectedMatchChange() {
            return expectedMatchChange;
        }

        public String getMessage() {
            return message;
        }
    }
}
