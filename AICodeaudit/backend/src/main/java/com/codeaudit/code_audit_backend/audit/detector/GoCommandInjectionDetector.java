package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * High-confidence Go command injection detector.
 * It reports user-controlled executable names and user-controlled shell command strings.
 */
public class GoCommandInjectionDetector implements SecurityIssueDetector {

    private static final String TYPE = "COMMAND_INJECTION";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的Go命令注入漏洞：HTTP输入进入系统命令执行API。";
    private static final String RECOMMENDATION = "避免将用户输入传给exec.Command的可执行文件或shell命令字符串；固定命令路径，并对参数做白名单校验。";
    private static final String SLINK = "go-command-injection";

    private static final Pattern SINK_PATTERN = Pattern.compile(
            "\\bexec\\.(?:Command|CommandContext)\\s*\\("
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (!GoDetectorSupport.isGo(language, filePath) || code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> taintedVariables = GoDetectorSupport.collectTaintedVariables(lines);
        Set<String> fingerprints = new HashSet<String>();
        String currentMethod = "";

        for (int i = 0; i < lines.length; i++) {
            String line = GoDetectorSupport.stripLineComment(lines[i]);
            String functionName = GoDetectorSupport.functionName(line);
            if (functionName != null) {
                currentMethod = functionName;
            }
            if (!SINK_PATTERN.matcher(line).find()) {
                continue;
            }

            List<String> args = GoDetectorSupport.sinkArguments(line, SINK_PATTERN);
            String reason = unsafeCommandReason(args, taintedVariables);
            if (reason != null) {
                addFinding(vulnerabilities, fingerprints, filePath, i + 1, currentMethod, reason);
            }
        }

        return vulnerabilities;
    }

    private String unsafeCommandReason(List<String> args, Set<String> taintedVariables) {
        if (args == null || args.isEmpty()) {
            return null;
        }
        String executable = args.get(0);
        if (GoDetectorSupport.isTaintedExpression(executable, taintedVariables)) {
            return "HTTP输入控制Go命令可执行文件";
        }
        if (!isShellExecutable(executable) || args.size() < 3 || !isShellCommandFlag(args.get(1))) {
            return null;
        }
        if (GoDetectorSupport.isTaintedExpression(args.get(2), taintedVariables)) {
            return "HTTP输入进入Go shell命令字符串";
        }
        return null;
    }

    private boolean isShellExecutable(String expression) {
        String value = GoDetectorSupport.literalValue(expression);
        if (value == null) {
            return false;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return "sh".equals(lower)
                || "/bin/sh".equals(lower)
                || "bash".equals(lower)
                || "/bin/bash".equals(lower)
                || "cmd".equals(lower)
                || "cmd.exe".equals(lower)
                || "powershell".equals(lower)
                || "powershell.exe".equals(lower)
                || "pwsh".equals(lower);
    }

    private boolean isShellCommandFlag(String expression) {
        String value = GoDetectorSupport.literalValue(expression);
        return "-c".equals(value) || "/c".equalsIgnoreCase(value);
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities,
                            Set<String> fingerprints,
                            String filePath,
                            int lineNumber,
                            String methodName,
                            String reason) {
        String fingerprint = (filePath != null ? filePath : "") + "|" + lineNumber + "|" + reason;
        if (fingerprints.add(fingerprint)) {
            vulnerabilities.add(GoDetectorSupport.finding(
                    TYPE,
                    SEVERITY,
                    DESCRIPTION + " " + reason,
                    RECOMMENDATION,
                    SLINK,
                    filePath,
                    lineNumber,
                    methodName));
        }
    }
}
