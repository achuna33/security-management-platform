package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.PatternCandidateDTO;
import com.codeaudit.code_audit_backend.service.PatternGenerationService;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class PatternGenerationServiceImpl implements PatternGenerationService {

    private static final Pattern CALL_PATTERN = Pattern.compile("([a-zA-Z_$][\\w$]*)(?:\\.([a-zA-Z_$][\\w$]*))+\\s*\\(");
    private static final Pattern CLASS_METHOD_PATTERN = Pattern.compile("([a-zA-Z_$][\\w$.]+)\\s*[.#]\\s*([a-zA-Z_$][\\w$]*)\\s*\\(");

    @Override
    public List<PatternCandidateDTO> generate(String mode, String functionInput) {
        if (!StringUtils.hasText(functionInput)) {
            throw new IllegalArgumentException("函数输入不能为空");
        }
        String normalizedMode = StringUtils.hasText(mode) ? mode.trim().toLowerCase(Locale.ROOT) : "code";
        if ("ai".equals(normalizedMode)) {
            return generateByAiHeuristic(functionInput.trim());
        }
        return generateByCode(functionInput.trim());
    }

    private List<PatternCandidateDTO> generateByCode(String input) {
        List<PatternCandidateDTO> candidates = new ArrayList<>();

        String lower = input.toLowerCase(Locale.ROOT);
        if (lower.contains("runtime") && lower.contains("exec")) {
            candidates.add(new PatternCandidateDTO(
                    "java\\.lang\\.Runtime\\.exec.*",
                    "code",
                    98,
                    "映射到调用图 Method.logicalId"
            ));
        }
        if (lower.contains("processbuilder")) {
            candidates.add(new PatternCandidateDTO(
                    "java\\.lang\\.ProcessBuilder\\.(?:start|startPipeline).*",
                    "code",
                    96,
                    "映射到 ProcessBuilder 执行方法"
            ));
        }

        Matcher exactMatcher = CLASS_METHOD_PATTERN.matcher(input);
        if (exactMatcher.find()) {
            String className = exactMatcher.group(1).trim();
            String methodName = exactMatcher.group(2).trim();
            candidates.add(new PatternCandidateDTO(
                    className.replace(".", "\\.") + "\\." + methodName + ".*",
                    "code",
                    95,
                    "从类名+方法名生成 Method.logicalId 正则"
            ));
            candidates.add(new PatternCandidateDTO(
                    className + "." + methodName + "\\(.*\\)",
                    "code",
                    88,
                    "保留参数占位，适配同名重载方法"
            ));
        }

        Matcher matcher = CALL_PATTERN.matcher(input);
        if (matcher.find()) {
            String callExpr = matcher.group(0).replace("(", "").trim();
            candidates.add(new PatternCandidateDTO(
                    callExpr,
                    "code",
                    86,
                    "从调用表达式中提取方法链"
            ));
            candidates.add(new PatternCandidateDTO(
                    callExpr.replace(".", "\\."),
                    "code",
                    80,
                    "转义点号，便于正则匹配"
            ));
        }

        if (candidates.isEmpty()) {
            String token = input.replaceAll("\\s+", " ").trim();
            candidates.add(new PatternCandidateDTO(
                    token,
                    "code",
                    60,
                    "未识别标准调用结构，返回原始输入"
            ));
            candidates.add(new PatternCandidateDTO(
                    Pattern.quote(token),
                    "code",
                    55,
                    "对原始输入进行正则转义"
            ));
        }
        return dedupe(candidates);
    }

    private List<PatternCandidateDTO> generateByAiHeuristic(String input) {
        List<PatternCandidateDTO> candidates = new ArrayList<>();
        String lower = input.toLowerCase(Locale.ROOT);

        // lightweight "AI" heuristic candidates
        if (lower.contains("runtime") && lower.contains("exec")) {
            candidates.add(new PatternCandidateDTO(
                    "java\\.lang\\.Runtime\\.exec\\(.*\\)",
                    "ai",
                    92,
                    "识别到命令执行语义(Runtime.exec)"
            ));
        }
        if (lower.contains("processbuilder")) {
            candidates.add(new PatternCandidateDTO(
                    "java\\.lang\\.ProcessBuilder\\..*",
                    "ai",
                    90,
                    "识别到进程构建与命令执行语义"
            ));
        }
        if (lower.contains("filereader") || lower.contains("new file(") || lower.contains("read")) {
            candidates.add(new PatternCandidateDTO(
                    "java\\.io\\.FileReader\\.<init>\\(.*\\)",
                    "ai",
                    84,
                    "识别到文件读取语义"
            ));
        }
        if (lower.contains("multipartfile") || lower.contains("transferTo".toLowerCase(Locale.ROOT))) {
            candidates.add(new PatternCandidateDTO(
                    "org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo\\(.*\\)",
                    "ai",
                    90,
                    "识别到文件上传落盘语义"
            ));
        }

        // fallback to code extraction as AI backup
        List<PatternCandidateDTO> codeCandidates = generateByCode(input);
        for (PatternCandidateDTO candidate : codeCandidates) {
            candidates.add(new PatternCandidateDTO(
                    candidate.getPattern(),
                    "ai",
                    Math.max(50, candidate.getConfidence() - 8),
                    "AI 语义未完全确定，结合代码结构推断"
            ));
        }
        return dedupe(candidates);
    }

    private List<PatternCandidateDTO> dedupe(List<PatternCandidateDTO> input) {
        List<PatternCandidateDTO> result = new ArrayList<>();
        for (PatternCandidateDTO candidate : input) {
            boolean exists = false;
            for (PatternCandidateDTO existing : result) {
                if (existing.getPattern().equals(candidate.getPattern())) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                result.add(candidate);
            }
            if (result.size() >= 6) {
                break;
            }
        }
        return result;
    }
}
