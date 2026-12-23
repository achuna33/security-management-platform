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
        // 路径与条目完全一致的事实优先；没有可用结果再看只差一层目录前缀的（见 sameFile）。
        // 分两趟是为了不让尾段匹配把原本精确命中的唯一事实搅成歧义。
        List<SourceMethodBoundary> exact = new ArrayList<SourceMethodBoundary>();
        List<SourceMethodBoundary> byTail = new ArrayList<SourceMethodBoundary>();
        for (SourceMethodBoundary boundary : boundaries) {
            if (boundary == null || boundary.getFile() == null) continue;
            if (file.equals(boundary.getFile())) exact.add(boundary);
            else if (sameFile(file, boundary.getFile())) byTail.add(boundary);
        }
        SourceEvidenceBundle direct = matchWorkerBoundaries(artifactRef, file, bytes, methodName, anchorLine, maxChars,
                expectedParser, exact);
        if ("FOUND".equals(direct.getResolution()) || byTail.isEmpty()
                || "AMBIGUOUS".equals(direct.getResolution())) return direct;
        SourceEvidenceBundle tail = matchWorkerBoundaries(artifactRef, file, bytes, methodName, anchorLine, maxChars,
                expectedParser, byTail);
        return exact.isEmpty() || "FOUND".equals(tail.getResolution()) ? tail : direct;
    }

    private static SourceEvidenceBundle matchWorkerBoundaries(String artifactRef, String file, byte[] bytes,
            String methodName, Integer anchorLine, int maxChars, String expectedParser,
            List<SourceMethodBoundary> boundaries) {
        List<SourceEvidenceBundle> matches = new ArrayList<SourceEvidenceBundle>();
        String rejection = "METHOD_BOUNDARY_FACTS_MISSING";
        for (SourceMethodBoundary boundary : boundaries) {
            if (!nameMatches(methodName, boundary)) continue;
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

    /**
     * 条目与事实是否指同一文件：路径相等，或条目只多出一层目录前缀。worker 记的 {@code file} 是它眼里的
     * 相对路径（{@code app.py}），归档条目可能带顶层目录（{@code proj/app.py}）——调用链帧按尾段匹配到条目后，
     * 拿条目全名去和事实精确比较会永远对不上。路径放宽不放宽内容：每条事实仍按条目字节 sha256 校验。
     */
    static boolean sameFile(String entry, String factFile) {
        if (entry == null || factFile == null) return false;
        if (entry.equals(factFile)) return true;
        return !factFile.startsWith("/") && !factFile.contains("\\") && entry.endsWith("/" + factFile);
    }

    /**
     * 请求名与边界事实是否指同一方法：短名或限定名相等即可。PHP 的限定名带命名空间
     * （{@code App\Services\CartService::total}），而调用链帧从 logicalId 取到的限定段只有短类名
     * （{@code CartService::total}），因此类限定请求额外接受「命名空间 + 请求名」的事实。
     * 只在请求带 {@code ::} 时放宽；同一文件里两个命名空间下同名类的同名方法会各自命中，按歧义处理。
     */
    static boolean nameMatches(String requested, SourceMethodBoundary boundary) {
        if (requested.equals(boundary.getMethodName()) || requested.equals(boundary.getQualifiedName())) return true;
        String qualified = boundary.getQualifiedName();
        return requested.contains("::") && qualified != null && qualified.endsWith("\\" + requested);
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
