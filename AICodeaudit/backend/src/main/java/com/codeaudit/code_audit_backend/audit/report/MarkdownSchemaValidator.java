package com.codeaudit.code_audit_backend.audit.report;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@Component
public class MarkdownSchemaValidator {

    private static final List<String> REQUIRED_SECTIONS = Arrays.asList(
            "# 审计报告",
            "## 审计范围",
            "## 风险摘要",
            "## 漏洞清单",
            "## 证据与调用链",
            "## 修复建议",
            "## 复测建议",
            "## 限制与置信度"
    );

    private static final int MIN_CHARS = 500;

    public ValidationResult validate(String markdown) {
        List<String> missing = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        if (markdown == null || markdown.trim().isEmpty()) {
            missing.addAll(REQUIRED_SECTIONS);
            return new ValidationResult(false, missing, warnings, 0);
        }

        for (String section : REQUIRED_SECTIONS) {
            if (!markdown.contains(section)) {
                missing.add(section);
            }
        }

        if (markdown.length() < MIN_CHARS) {
            warnings.add("报告内容过短（" + markdown.length() + " 字符），可能不完整");
        }

        if (!markdown.contains("短期修复") && !markdown.contains("长期治理")) {
            warnings.add("修复建议缺少「短期修复」或「长期治理」层次");
        }

        if (!markdown.contains("通过标准")) {
            warnings.add("复测建议缺少「通过标准」");
        }

        boolean passed = missing.isEmpty();
        int score = calculateScore(missing, warnings);
        return new ValidationResult(passed, missing, warnings, score);
    }

    private int calculateScore(List<String> missing, List<String> warnings) {
        int score = 100;
        score -= missing.size() * 12;
        score -= warnings.size() * 3;
        return Math.max(0, score);
    }

    public static class ValidationResult {
        private final boolean passed;
        private final List<String> missingSections;
        private final List<String> warnings;
        private final int score;

        public ValidationResult(boolean passed, List<String> missingSections,
                                List<String> warnings, int score) {
            this.passed = passed;
            this.missingSections = missingSections;
            this.warnings = warnings;
            this.score = score;
        }

        public boolean isPassed() { return passed; }
        public List<String> getMissingSections() { return missingSections; }
        public List<String> getWarnings() { return warnings; }
        public int getScore() { return score; }

        public String toIssuesSummary() {
            if (passed && warnings.isEmpty()) return "";
            StringBuilder sb = new StringBuilder();
            if (!missingSections.isEmpty()) {
                sb.append("缺失章节：").append(String.join("、", missingSections));
            }
            if (!warnings.isEmpty()) {
                if (sb.length() > 0) sb.append("；");
                sb.append("警告：").append(String.join("、", warnings));
            }
            return sb.toString();
        }
    }
}
