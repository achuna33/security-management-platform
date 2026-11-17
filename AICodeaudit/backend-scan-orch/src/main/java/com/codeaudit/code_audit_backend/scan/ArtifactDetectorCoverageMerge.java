package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisCompleteness;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * J-05：附加检测器（轻量文本）覆盖不得冒充调用图污点主引擎完成。
 */
public final class ArtifactDetectorCoverageMerge {

    public static final String LIGHTWEIGHT = "ARTIFACT_DETECTOR_LIGHTWEIGHT";
    public static final String NOT_MAIN_ENGINE_TAINT = "ARTIFACT_DETECTOR_NOT_MAIN_ENGINE_TAINT";

    private ArtifactDetectorCoverageMerge() {
    }

    public static Decision merge(AnalysisCompleteness mainCompleteness,
                                 String engine,
                                 String language,
                                 int detectorCandidateCount,
                                 boolean pipelineErrorWarnings) {
        List<AnalysisWarning> warnings = new ArrayList<AnalysisWarning>();
        warnings.add(AnalysisWarning.builder()
                .code(LIGHTWEIGHT)
                .message("附加检测器为轻量文本检测，不是调用图污点主引擎")
                .stage(ScanStage.SAST_SCAN.name())
                .severity("INFO")
                .count(Math.max(0, detectorCandidateCount))
                .build());

        boolean detectorOnly = languageLacksMainEngineTaint(engine, language);
        AnalysisCompleteness completeness = mainCompleteness == null
                ? AnalysisCompleteness.COMPLETE
                : mainCompleteness;
        boolean sastComplete = completeness != AnalysisCompleteness.PARTIAL
                && completeness != AnalysisCompleteness.FAILED
                && !pipelineErrorWarnings;

        if (detectorOnly) {
            warnings.add(AnalysisWarning.builder()
                    .code(NOT_MAIN_ENGINE_TAINT)
                    .message("语言 " + displayLanguage(language)
                            + " 仅有附加检测器覆盖，零命中不能当作该语言 SAST/污点分析已完成")
                    .stage(ScanStage.SAST_SCAN.name())
                    .severity("WARNING")
                    .count(Math.max(0, detectorCandidateCount))
                    .build());
            sastComplete = false;
            if (completeness != AnalysisCompleteness.FAILED) {
                completeness = AnalysisCompleteness.PARTIAL;
            }
        }

        return new Decision(completeness, sastComplete, warnings);
    }

    static boolean languageLacksMainEngineTaint(String engine, String language) {
        String normalizedEngine = AnalysisEngineCodes.normalize(engine);
        if (LanguageCodes.isJavaScript(language)) {
            return !AnalysisEngineCodes.NODE_SAST.equals(normalizedEngine);
        }
        // PYTHON_SAST 落地后 python 与 javascript 同口径：仅主引擎执行时视为有污点覆盖
        if (LanguageCodes.isPython(language)) {
            return !AnalysisEngineCodes.PYTHON_SAST.equals(normalizedEngine);
        }
        // CPP_SAST 落地后 cpp 同口径：worker 污点覆盖，主引擎未执行时才补轻量检测器
        if (LanguageCodes.isCpp(language)) {
            return !AnalysisEngineCodes.CPP_SAST.equals(normalizedEngine);
        }
        return false;
    }

    private static String displayLanguage(String language) {
        if (!StringUtils.hasText(language)) {
            return "unknown";
        }
        return language.trim();
    }

    public static final class Decision {
        private final AnalysisCompleteness completeness;
        private final boolean sastCompleteForMerge;
        private final List<AnalysisWarning> warnings;

        Decision(AnalysisCompleteness completeness,
                 boolean sastCompleteForMerge,
                 List<AnalysisWarning> warnings) {
            this.completeness = completeness;
            this.sastCompleteForMerge = sastCompleteForMerge;
            this.warnings = warnings == null
                    ? Collections.<AnalysisWarning>emptyList()
                    : Collections.unmodifiableList(new ArrayList<AnalysisWarning>(warnings));
        }

        public AnalysisCompleteness getCompleteness() {
            return completeness;
        }

        public boolean isSastCompleteForMerge() {
            return sastCompleteForMerge;
        }

        public List<AnalysisWarning> getWarnings() {
            return warnings;
        }

        public String getMessage() {
            StringBuilder text = new StringBuilder();
            for (AnalysisWarning warning : warnings) {
                if (warning != null && warning.getMessage() != null) {
                    text.append(warning.getMessage()).append('\n');
                }
            }
            return text.toString();
        }

        public void applyTo(com.codeaudit.code_audit_backend.analysis.AnalysisResult result) {
            if (result == null) {
                return;
            }
            List<AnalysisWarning> merged = new ArrayList<AnalysisWarning>();
            if (result.getWarnings() != null) {
                merged.addAll(result.getWarnings());
            }
            merged.addAll(warnings);
            result.setWarnings(merged);
            result.setCompleteness(completeness);
            if (!sastCompleteForMerge && !StringUtils.hasText(result.getDegradedReason())) {
                for (AnalysisWarning warning : warnings) {
                    if (NOT_MAIN_ENGINE_TAINT.equals(warning.getCode())) {
                        result.setDegradedReason(warning.getMessage());
                        break;
                    }
                }
            }
        }
    }
}
