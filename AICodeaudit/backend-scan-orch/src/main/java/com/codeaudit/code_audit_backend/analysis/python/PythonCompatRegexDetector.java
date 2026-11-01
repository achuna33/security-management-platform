package com.codeaudit.code_audit_backend.analysis.python;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Frozen regex fallback: never HIGH/PROVEN, never a call graph, hit=false via INCONCLUSIVE.
 */
public final class PythonCompatRegexDetector {

    private static final Pattern EVAL = Pattern.compile("\\beval\\s*\\(");
    private static final Pattern OS_SYSTEM = Pattern.compile("\\bos\\.system\\s*\\(");
    private static final Pattern PICKLE_LOADS = Pattern.compile("\\bpickle\\.loads?\\s*\\(");

    private PythonCompatRegexDetector() {
    }

    public static List<UnifiedFinding> scan(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return Collections.emptyList();
        }
        List<UnifiedFinding> out = new ArrayList<UnifiedFinding>();
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile).forEach((file) -> {
                String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                if (!name.endsWith(".py")) {
                    return;
                }
                try {
                    String text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
                    add(out, file, root, text, EVAL, "python-code-execution");
                    add(out, file, root, text, OS_SYSTEM, "python-command-injection");
                    add(out, file, root, text, PICKLE_LOADS, "python-pickle-deserialization");
                } catch (IOException ignored) {
                    // skip unreadable
                }
            });
        }
        return out;
    }

    private static void add(List<UnifiedFinding> out, Path file, Path root, String text,
                            Pattern pattern, String ruleCode) {
        Matcher matcher = pattern.matcher(text);
        if (!matcher.find()) {
            return;
        }
        UnifiedFinding finding = new UnifiedFinding();
        finding.setEngine(AnalysisEngineCodes.PYTHON_SAST);
        finding.setRuleCode(ruleCode);
        finding.setType("PATTERN");
        finding.setSeverity("MEDIUM");
        finding.setFile(root.relativize(file).toString().replace('\\', '/'));
        finding.setLine(1);
        finding.setProofStatus(FindingVerdict.INCONCLUSIVE);
        finding.setConfidenceScore(0.20d);
        finding.setDegradationReason("PYTHON_SAST_COMPAT_FALLBACK");
        out.add(finding);
    }
}
