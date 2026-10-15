package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.MapperCallerGraphQueryResult;
import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * 为制品附加 SQL 注入结果补真实调用栈。
 * <p>
 * 原则：
 * - 优先复用现有 Neo4j 调用图
 * - 找不到真实链时返回 null，由上层继续使用单节点 fallback
 * - 不改 detector / AST 主链，只做结果增强
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactFindingCallGraphResolver {

    private static final String VAR_ALPHABET = "abcdefghijklmnopqrstuvwxyz";
    static final long MAX_ENTRY_BYTES = 256L * 1024L * 1024L;
    // 依赖入包后制品常态 300MB+，总量闸放宽到 2GB（工作量闸，内存由单 entry 上限约束）
    static final long MAX_TOTAL_BYTES = 2L * 1024L * 1024L * 1024L;
    private static final Pattern XML_NAMESPACE_PATTERN = Pattern.compile(
            "<\\s*mapper\\b[^>]*\\bnamespace\\s*=\\s*[\"']([^\"']+)[\"']",
            Pattern.CASE_INSENSITIVE
    );

    private final MethodRepository methodRepository;
    private final SastCallChainQueryService sastCallChainQueryService;
    private final CallGraphParseService callGraphParseService;

    @Value("${scan.artifact-detector.call-chain-max-depth:6}")
    private int callChainMaxDepth;

    @Value("${scan.artifact-detector.call-chain-timeout-seconds:8}")
    private int queryTimeoutSeconds;

    @Value("${scan.artifact-detector.call-chain-limit:50}")
    private int callChainLimit;

    @Value("${scan.artifact-detector.call-chain-auto-expand-max-limit:200}")
    private int callChainAutoExpandMaxLimit;

    public String resolve(Long projectId, VulnerabilityDTO dto, String artifactFilename) {
        if (projectId == null || dto == null || !StringUtils.hasText(dto.getMethodName())) {
            return null;
        }
        String xmlNamespace = resolveXmlNamespace(dto, artifactFilename);
        List<Method> sinks = resolveSinkMethods(projectId, dto, xmlNamespace);
        if (sinks.isEmpty()) {
            return null;
        }
        List<String> sinkIds = new ArrayList<String>();
        for (Method sink : sinks) {
            if (sink != null && StringUtils.hasText(sink.getId())) {
                sinkIds.add(sink.getId());
            }
        }
        if (sinkIds.isEmpty()) {
            return null;
        }
        MapperCallerGraphQueryResult callerGraph = queryMapperCallerGraph(projectId, sinkIds);
        if (callerGraph == null || !callerGraph.hasChains()) {
            return null;
        }
        return buildCallGraph(dto, callerGraph);
    }

    private MapperCallerGraphQueryResult queryMapperCallerGraph(Long projectId, List<String> sinkIds) {
        int initialLimit = Math.max(1, callChainLimit);
        int maxLimit = SastCallChainQueryService.resolveAutoExpandMaxLimit(
                initialLimit, callChainAutoExpandMaxLimit);
        int maxDepth = Math.max(2, callChainMaxDepth);
        int timeoutSeconds = Math.max(3, queryTimeoutSeconds);
        int effectiveLimit = initialLimit;
        MapperCallerGraphQueryResult callerGraph;
        do {
            callerGraph = sastCallChainQueryService.queryMapperCallerGraphByMethodIds(
                    projectId,
                    sinkIds,
                    Integer.valueOf(effectiveLimit),
                    Integer.valueOf(maxDepth),
                    Integer.valueOf(timeoutSeconds));
            if (callerGraph == null || !callerGraph.isTruncated() || effectiveLimit >= maxLimit) {
                break;
            }
            int nextLimit = SastCallChainQueryService.nextExpandedLimit(effectiveLimit, maxLimit);
            if (nextLimit <= effectiveLimit) {
                break;
            }
            log.info("[ArtifactFindingCallGraphResolver] mapper 上游调用图命中上限，自动扩容 projectId={} "
                            + "sinkCount={} limit={} nextLimit={} maxLimit={}",
                    projectId, sinkIds.size(), effectiveLimit, nextLimit, maxLimit);
            effectiveLimit = nextLimit;
        } while (true);
        return callerGraph;
    }

    private List<Method> resolveSinkMethods(Long projectId, VulnerabilityDTO dto, String xmlNamespace) {
        List<Method> candidates = new ArrayList<Method>();
        if (StringUtils.hasText(xmlNamespace)) {
            candidates.addAll(methodRepository.findByProjectIdAndClassNameAndMethodName(
                    projectId, xmlNamespace.trim(), dto.getMethodName().trim()));
        }
        // Mapper XML 的 namespace 是 statement id 到接口方法的强绑定；命中后不再按文件名扩散。
        if (candidates.isEmpty()) {
            for (String className : candidateClassNames(dto.getFile())) {
                candidates.addAll(methodRepository.findByProjectIdAndClassNameAndMethodName(
                        projectId, className, dto.getMethodName().trim()));
            }
        }

        if (candidates.isEmpty()) {
            String simpleClassName = inferSimpleClassName(dto.getFile());
            if (StringUtils.hasText(simpleClassName)) {
                candidates.addAll(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                        projectId, simpleClassName, dto.getMethodName().trim()));
            }
        }

        if (candidates.isEmpty()) {
            return candidates;
        }
        List<Method> ordered = new ArrayList<Method>(candidates);
        ordered.sort((left, right) -> {
            int scoreCompare = Integer.compare(candidateScore(right, dto), candidateScore(left, dto));
            if (scoreCompare != 0) {
                return scoreCompare;
            }
            String leftId = left != null && left.getId() != null ? left.getId() : "";
            String rightId = right != null && right.getId() != null ? right.getId() : "";
            return leftId.compareTo(rightId);
        });
        Map<String, Method> unique = new java.util.LinkedHashMap<String, Method>();
        for (Method candidate : ordered) {
            if (candidate == null || !StringUtils.hasText(candidate.getId())) {
                continue;
            }
            unique.putIfAbsent(candidate.getId(), candidate);
        }
        return new ArrayList<Method>(unique.values());
    }

    private String resolveXmlNamespace(VulnerabilityDTO dto, String artifactFilename) {
        if (dto == null || !isXmlFinding(dto.getFile()) || !StringUtils.hasText(artifactFilename)) {
            return "";
        }
        String xml = readArtifactEntryText(artifactFilename, dto.getFile());
        if (!StringUtils.hasText(xml)) {
            return "";
        }
        Matcher matcher = XML_NAMESPACE_PATTERN.matcher(xml);
        if (!matcher.find()) {
            return "";
        }
        return matcher.group(1) != null ? matcher.group(1).trim() : "";
    }

    private Method pickBestCandidate(List<Method> candidates, VulnerabilityDTO dto) {
        Method best = null;
        int bestScore = Integer.MIN_VALUE;
        for (Method candidate : candidates) {
            int score = candidateScore(candidate, dto);
            if (best == null || score > bestScore) {
                best = candidate;
                bestScore = score;
            }
        }
        return best;
    }

    private int candidateScore(Method candidate, VulnerabilityDTO dto) {
        if (candidate == null) {
            return Integer.MIN_VALUE;
        }
        String file = normalizePath(dto.getFile());
        String preferredClass = ArtifactPathNormalizer.toClassName(dto.getFile());
        String simpleClassName = inferSimpleClassName(dto.getFile());
        int score = 0;
        String candidateClass = candidate.getClassName() != null ? candidate.getClassName() : "";
        if (StringUtils.hasText(preferredClass) && candidateClass.equals(preferredClass)) {
            score += 100;
        }
        if (StringUtils.hasText(simpleClassName)
                && (candidateClass.endsWith("." + simpleClassName)
                || candidateClass.equals(simpleClassName)
                || candidateClass.endsWith("$" + simpleClassName))) {
            score += 60;
        }
        if (file.endsWith(".java") && candidateClass.replace('.', '/').endsWith(stripJavaSuffix(file))) {
            score += 20;
        }
        if (dto.getMethodName() != null && dto.getMethodName().equals(candidate.getName())) {
            score += 10;
        }
        return score;
    }

    private String buildCallGraph(VulnerabilityDTO dto, MapperCallerGraphQueryResult callerGraph) {
        Map<String, Object> row = new HashMap<String, Object>(callerGraph.getChains().get(0));
        patchSinkNodeInRow(row, dto);
        for (Map<String, Object> chain : callerGraph.getChains()) {
            patchSinkNodeInRow(chain, dto);
        }
        patchSinkNodeMap(callerGraph.getSink(), dto);
        row.put("mapperCallerGraph", callerGraph.toMap());
        return JSONObject.toJSONString(row);
    }

    private void patchSinkNodeInRow(Map<String, Object> row, VulnerabilityDTO dto) {
        if (row == null) {
            return;
        }
        Object relationshipObj = row.get("relationship");
        if (!(relationshipObj instanceof String) || !StringUtils.hasText((String) relationshipObj)) {
            return;
        }
        String[] vars = ((String) relationshipObj).split("->");
        if (vars.length == 0) {
            return;
        }
        Object nodeObj = row.get(vars[vars.length - 1]);
        if (nodeObj instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            patchSinkNodeMap(node, dto);
        }
    }

    @SuppressWarnings("unchecked")
    private void patchSinkNodeMap(Map<String, Object> nodeMap, VulnerabilityDTO dto) {
        if (nodeMap == null) {
            return;
        }
        Object propsObj = nodeMap.get("properties");
        if (!(propsObj instanceof Map)) {
            return;
        }
        Map<String, Object> props = (Map<String, Object>) propsObj;
        if (StringUtils.hasText(dto.getMethodName())) {
            props.put("name", dto.getMethodName().trim());
            nodeMap.put("name", dto.getMethodName().trim());
        }
        if (StringUtils.hasText(dto.getLine())) {
            props.put("line", dto.getLine().trim());
        }
        if (StringUtils.hasText(dto.getFile()) && looksLikeEntryPath(dto.getFile())) {
            props.put("className", normalizePath(dto.getFile()));
        }
    }

    private Set<String> candidateClassNames(String file) {
        Set<String> result = new LinkedHashSet<String>();
        String className = ArtifactPathNormalizer.toClassName(file);
        if (StringUtils.hasText(className)) {
            result.add(className);
        }
        String normalized = normalizePath(file);
        if (normalized.endsWith(".xml")) {
            String simple = inferSimpleClassName(file);
            if (StringUtils.hasText(simple)) {
                result.add(simple);
            }
        }
        return result;
    }

    private String inferSimpleClassName(String file) {
        String normalized = normalizePath(file);
        if (!StringUtils.hasText(normalized)) {
            return "";
        }
        int slash = normalized.lastIndexOf('/');
        String name = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        if (name.endsWith(".java")) {
            name = name.substring(0, name.length() - 5);
        } else if (name.endsWith(".class")) {
            name = name.substring(0, name.length() - 6);
        } else if (name.endsWith(".xml")) {
            name = name.substring(0, name.length() - 4);
        }
        return name;
    }

    private String normalizePath(String path) {
        return ArtifactPathNormalizer.normalize(path);
    }

    private boolean looksLikeEntryPath(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String lower = value.trim().toLowerCase(Locale.ROOT);
        return lower.contains("/") || lower.endsWith(".java") || lower.endsWith(".xml") || lower.endsWith(".class");
    }

    private String stripJavaSuffix(String normalizedPath) {
        String path = normalizedPath;
        if (path.endsWith(".java")) {
            path = path.substring(0, path.length() - 5);
        }
        return path;
    }

    private boolean isXmlFinding(String file) {
        return StringUtils.hasText(file) && normalizePath(file).toLowerCase(Locale.ROOT).endsWith(".xml");
    }

    private String readArtifactEntryText(String artifactFilename, String entryPath) {
        try {
            Path artifactPath = callGraphParseService.resolveUploadedArtifactPath(artifactFilename);
            if (artifactPath == null || !StringUtils.hasText(entryPath)) {
                return "";
            }
            String normalizedEntry = normalizePath(entryPath);
            byte[] bytes;
            if (Files.isDirectory(artifactPath)) {
                Path target = artifactPath.resolve(normalizedEntry);
                if (!Files.exists(target)) {
                    return "";
                }
                long size = Files.size(target);
                if (size > MAX_ENTRY_BYTES) {
                    throw new IOException("artifact resolver entry exceeds max size: " + normalizedEntry);
                }
                bytes = Files.readAllBytes(target);
            } else {
                bytes = readArchiveEntryBytes(artifactPath, normalizedEntry);
            }
            return bytes == null || bytes.length == 0 ? "" : new String(bytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            log.debug("[ArtifactFindingCallGraphResolver] 读取 XML namespace 失败 artifact={} entry={} msg={}",
                    artifactFilename, entryPath, e.getMessage());
            return "";
        }
    }

    private byte[] readArchiveEntryBytes(Path artifactPath, String entryPath) throws IOException {
        try (InputStream inputStream = Files.newInputStream(artifactPath)) {
            return readArchiveEntryBytes(inputStream, entryPath, "", MAX_ENTRY_BYTES, MAX_TOTAL_BYTES);
        }
    }

    byte[] readArchiveEntryBytes(InputStream inputStream,
                                 String entryPath,
                                 String prefix,
                                 long maxEntryBytes,
                                 long maxTotalBytes) throws IOException {
        long entryLimit = normalizeReadLimit(maxEntryBytes);
        ReadBudget budget = new ReadBudget(normalizeReadLimit(maxTotalBytes));
        return readArchiveEntryBytes(inputStream, entryPath, prefix, entryLimit, budget);
    }

    private byte[] readArchiveEntryBytes(InputStream inputStream,
                                         String entryPath,
                                         String prefix,
                                         long maxEntryBytes,
                                         ReadBudget budget) throws IOException {
        ZipInputStream zis = new ZipInputStream(inputStream);
        try {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName().replace('\\', '/');
                if (entry.isDirectory()) {
                    zis.closeEntry();
                    continue;
                }
                String fullPath = prefix.isEmpty() ? name : prefix + name;
                if (entryPath.equals(ArtifactPathNormalizer.normalize(fullPath))) {
                    return readAllBytes(zis, maxEntryBytes, budget);
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if ((lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".zip"))
                        && entryPath.startsWith(ArtifactPathNormalizer.normalize(fullPath + "!"))) {
                    byte[] nested = readAllBytes(zis, maxEntryBytes, budget);
                    byte[] found = readArchiveEntryBytes(
                            new ByteArrayInputStream(nested),
                            entryPath,
                            fullPath + "!",
                            maxEntryBytes,
                            budget);
                    if (found != null && found.length > 0) {
                        return found;
                    }
                }
                zis.closeEntry();
            }
            return null;
        } finally {
            zis.close();
        }
    }

    private byte[] readAllBytes(InputStream in,
                                long maxEntryBytes,
                                ReadBudget budget) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        long total = 0L;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > maxEntryBytes) {
                throw new IOException("artifact resolver entry exceeds max size: " + maxEntryBytes);
            }
            budget.reserve(read);
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private long normalizeReadLimit(long value) {
        return Math.max(1L, value);
    }

    private static final class ReadBudget {
        private final long maxBytes;
        private long consumedBytes;

        private ReadBudget(long maxBytes) {
            this.maxBytes = maxBytes;
        }

        private void reserve(int bytes) throws IOException {
            consumedBytes += bytes;
            if (consumedBytes > maxBytes) {
                throw new IOException("artifact resolver entries exceed total max size: " + maxBytes);
            }
        }
    }
}
