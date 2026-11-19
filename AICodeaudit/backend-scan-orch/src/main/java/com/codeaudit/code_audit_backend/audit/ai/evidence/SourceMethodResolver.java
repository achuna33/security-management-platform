package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class SourceMethodResolver {
    public static final String VERSION = "snapshot-method-boundary/2.1";
    private SourceMethodResolver() {
    }

    public static SourceEvidenceBundle resolve(String artifactRef, String file, byte[] bytes,
            String methodName, Integer anchorLine, int maxChars) {
        return resolve(artifactRef, file, bytes, methodName, anchorLine, maxChars, Collections.emptyList());
    }

    public static SourceEvidenceBundle resolve(String artifactRef, String file, byte[] bytes,
            String methodName, Integer anchorLine, int maxChars, List<SourceMethodBoundary> boundaries) {
        if (methodName == null || methodName.trim().isEmpty() || anchorLine != null && anchorLine < 1) {
            return SourceEvidenceBundle.failure(artifactRef, file, "ERROR", "INVALID_METHOD_REQUEST");
        }
        if (file == null || !file.endsWith(".java")) {
            return workerMethod(artifactRef, file, bytes, methodName, anchorLine, maxChars, boundaries);
        }
        String decoded = new String(bytes, StandardCharsets.UTF_8);
        String parserSource = decoded.startsWith("\uFEFF") ? " " + decoded.substring(1) : decoded;
        ParseResult<CompilationUnit> parsed = new JavaParser(new ParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17).setTabSize(1)).parse(parserSource);
        if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
            return SourceEvidenceBundle.failure(artifactRef, file, "ERROR", "SOURCE_PARSE_FAILED");
        }
        List<CallableDeclaration<?>> candidates = new ArrayList<CallableDeclaration<?>>();
        candidates.addAll(parsed.getResult().get().findAll(MethodDeclaration.class));
        candidates.addAll(parsed.getResult().get().findAll(ConstructorDeclaration.class));
        List<CallableDeclaration<?>> matches = new ArrayList<CallableDeclaration<?>>();
        for (CallableDeclaration<?> candidate : candidates) {
            if (!methodName.equals(candidate.getNameAsString()) || !candidate.getRange().isPresent()) {
                continue;
            }
            com.github.javaparser.Range range = candidate.getRange().get();
            if (anchorLine == null || anchorLine >= range.begin.line && anchorLine <= range.end.line) {
                matches.add(candidate);
            }
        }
        if (matches.size() != 1) {
            return SourceEvidenceBundle.failure(artifactRef, file, matches.isEmpty() ? "NOT_FOUND" : "AMBIGUOUS",
                    matches.isEmpty() ? "METHOD_NOT_FOUND" : "METHOD_SELECTION_AMBIGUOUS");
        }
        CallableDeclaration<?> method = matches.get(0);
        com.github.javaparser.Range range = method.getRange().get();
        String source = new String(bytes, StandardCharsets.UTF_8);
        int start = offset(source, range.begin.line, range.begin.column);
        int end = offset(source, range.end.line, range.end.column + 1);
        SourceEvidenceBundle result = SourceEvidenceBundle.fromByteRange(artifactRef, file, bytes,
                source.substring(0, start).getBytes(StandardCharsets.UTF_8).length,
                source.substring(0, end).getBytes(StandardCharsets.UTF_8).length, Math.max(1, Math.min(maxChars, 24000)));
        if (!"FOUND".equals(result.getResolution())) {
            return result;
        }
        result.setExtractorVersion("javaparser-method/3.25.8");
        result.setResolvedMethodRange(new SourceEvidenceBundle.Range(range.begin.line, range.begin.column,
                range.end.line, range.end.column + 1));
        result.setExtent(method instanceof MethodDeclaration && !((MethodDeclaration) method).getBody().isPresent()
                ? "SIGNATURE_ONLY" : "METHOD_COMPLETE");
        return result;
    }

    private static SourceEvidenceBundle workerMethod(String artifactRef, String file, byte[] bytes,
            String methodName, Integer anchorLine, int maxChars, List<SourceMethodBoundary> boundaries) {
        String expectedParser = parserFor(file);
        if (expectedParser == null) return SourceEvidenceBundle.failure(artifactRef, file, "UNSUPPORTED", "METHOD_BOUNDARY_ADAPTER_UNAVAILABLE");
        List<SourceEvidenceBundle> matches = new ArrayList<SourceEvidenceBundle>();
        String rejection = "METHOD_BOUNDARY_FACTS_MISSING";
        for (SourceMethodBoundary boundary : boundaries) {
            if (boundary == null || !Objects.equals(file, boundary.getFile())
                    || !(methodName.equals(boundary.getMethodName()) || methodName.equals(boundary.getQualifiedName()))) continue;
            if (boundary.getContractVersion() != 2 || !expectedParser.equals(boundary.getParser())
                    || boundary.getParserVersion() == null || boundary.getParserVersion().trim().isEmpty()
                    || !"PARSED".equals(boundary.getParseStatus())
                    || !Arrays.asList("BODY_PRESENT", "SIGNATURE_ONLY").contains(boundary.getBodyState())
                    || boundary.getByteStart() == null || boundary.getByteEndExclusive() == null) {
                rejection = "METHOD_BOUNDARY_FACTS_INVALID";
                continue;
            }
            if (!SourceEvidenceBundle.sha256(bytes).equals(boundary.getSourceSha256())) {
                rejection = "METHOD_BOUNDARY_SOURCE_MISMATCH";
                continue;
            }
            SourceEvidenceBundle evidence = SourceEvidenceBundle.fromByteRange(artifactRef, file, bytes,
                    boundary.getByteStart(), boundary.getByteEndExclusive(), Math.max(1, maxChars));
            if (!"FOUND".equals(evidence.getResolution())) {
                rejection = evidence.getReasonCode();
                continue;
            }
            SourceEvidenceBundle.Range range = evidence.getExtractedRange();
            if (anchorLine != null && (anchorLine < range.getStartLine() || anchorLine > range.getEndLine())) continue;
            evidence.setResolvedMethodRange(range);
            evidence.setExtent("BODY_PRESENT".equals(boundary.getBodyState()) ? "METHOD_COMPLETE" : "SIGNATURE_ONLY");
            evidence.setExtractorVersion(boundary.getParser() + "/" + boundary.getParserVersion() + "/boundary-v2");
            matches.add(evidence);
        }
        if (matches.size() == 1) return matches.get(0);
        return SourceEvidenceBundle.failure(artifactRef, file, matches.isEmpty() ? "UNSUPPORTED" : "AMBIGUOUS",
                matches.isEmpty() ? rejection : "METHOD_SELECTION_AMBIGUOUS");
    }

    private static int offset(String source, int line, int column) {
        int offset = 0;
        for (int index = 1; index < line; index++) offset = source.indexOf('\n', offset) + 1;
        return offset + column - 1;
    }

    private static String parserFor(String file) {
        if (file == null) return null;
        if (file.endsWith(".go")) return "go/parser";
        if (file.endsWith(".py")) return "python/ast";
        if (file.endsWith(".php")) return "nikic/php-parser";
        if (file.endsWith(".cs")) return "roslyn";
        for (String extension : Arrays.asList(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")) {
            if (file.endsWith(extension)) return "typescript-api";
        }
        return null;
    }
}
