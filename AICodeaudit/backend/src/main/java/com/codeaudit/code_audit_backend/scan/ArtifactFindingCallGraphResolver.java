package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.neo4j.Neo4jRowMapper;
import com.codeaudit.code_audit_backend.neo4j.entity.Method;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.TransactionConfig;
import org.neo4j.driver.types.Node;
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
import java.time.Duration;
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
    private static final Pattern XML_NAMESPACE_PATTERN = Pattern.compile(
            "<\\s*mapper\\b[^>]*\\bnamespace\\s*=\\s*[\"']([^\"']+)[\"']",
            Pattern.CASE_INSENSITIVE
    );

    private final MethodRepository methodRepository;
    private final Driver neo4jDriver;
    private final CallGraphParseService callGraphParseService;

    @Value("${scan.artifact-detector.call-chain-max-depth:6}")
    private int callChainMaxDepth;

    @Value("${scan.artifact-detector.call-chain-timeout-seconds:8}")
    private int queryTimeoutSeconds;

    public String resolve(Long projectId, VulnerabilityDTO dto, String artifactFilename) {
        if (projectId == null || dto == null || !StringUtils.hasText(dto.getMethodName())) {
            return null;
        }
        String xmlNamespace = resolveXmlNamespace(dto, artifactFilename);
        Method sink = resolveSinkMethod(projectId, dto, xmlNamespace);
        if (sink == null || !StringUtils.hasText(sink.getId())) {
            return null;
        }
        List<Node> pathNodes = queryIncomingPath(projectId, sink.getId());
        if (pathNodes == null || pathNodes.size() < 2) {
            return null;
        }
        return buildCallGraph(dto, pathNodes);
    }

    private Method resolveSinkMethod(Long projectId, VulnerabilityDTO dto, String xmlNamespace) {
        List<Method> candidates = new ArrayList<Method>();
        if (StringUtils.hasText(xmlNamespace)) {
            candidates.addAll(methodRepository.findByProjectIdAndClassNameAndMethodName(
                    projectId, xmlNamespace.trim(), dto.getMethodName().trim()));
        }
        for (String className : candidateClassNames(dto.getFile())) {
            candidates.addAll(methodRepository.findByProjectIdAndClassNameAndMethodName(
                    projectId, className, dto.getMethodName().trim()));
        }

        if (candidates.isEmpty()) {
            String simpleClassName = inferSimpleClassName(dto.getFile());
            if (StringUtils.hasText(simpleClassName)) {
                candidates.addAll(methodRepository.findByProjectIdAndSimpleClassNameAndMethodName(
                        projectId, simpleClassName, dto.getMethodName().trim()));
            }
        }

        if (candidates.isEmpty()) {
            return null;
        }
        return pickBestCandidate(candidates, dto);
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
        String file = normalizePath(dto.getFile());
        String preferredClass = ArtifactPathNormalizer.toClassName(dto.getFile());
        String simpleClassName = inferSimpleClassName(dto.getFile());
        Method best = null;
        int bestScore = Integer.MIN_VALUE;
        for (Method candidate : candidates) {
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
            if (best == null || score > bestScore) {
                best = candidate;
                bestScore = score;
            }
        }
        return best;
    }

    private List<Node> queryIncomingPath(Long projectId, String methodId) {
        int maxDepth = Math.max(2, callChainMaxDepth);
        String cypher = "MATCH path = (root:Method)-[:CALLS*1.." + maxDepth + "]->(sink:Method) "
                + "WHERE root.projectId = $projectId AND sink.projectId = $projectId "
                + "AND (sink.id = $methodId OR sink.logicalId = $methodId) "
                + "RETURN nodes(path) AS pathNodes "
                + "ORDER BY length(path) DESC "
                + "LIMIT 1";
        TransactionConfig txConfig = TransactionConfig.builder()
                .withTimeout(Duration.ofSeconds(Math.max(3, queryTimeoutSeconds)))
                .build();
        try (Session session = neo4jDriver.session()) {
            return session.readTransaction(tx -> {
                Map<String, Object> params = new HashMap<String, Object>();
                params.put("projectId", projectId);
                params.put("methodId", methodId);
                Result result = tx.run(cypher, params);
                if (!result.hasNext()) {
                    return new ArrayList<Node>();
                }
                Record record = result.next();
                List<Object> raw = record.get("pathNodes").asList();
                List<Node> nodes = new ArrayList<Node>(raw.size());
                for (Object item : raw) {
                    if (item instanceof Node) {
                        nodes.add((Node) item);
                    }
                }
                return nodes;
            }, txConfig);
        } catch (Exception e) {
            log.warn("[ArtifactFindingCallGraphResolver] 查询真实调用链失败 projectId={} methodId={} msg={}",
                    projectId, methodId, e.getMessage());
            return new ArrayList<Node>();
        }
    }

    private String buildCallGraph(VulnerabilityDTO dto, List<Node> pathNodes) {
        Map<String, Object> row = new HashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        int limit = Math.min(pathNodes.size(), VAR_ALPHABET.length());
        for (int index = 0; index < limit; index++) {
            String var = String.valueOf(VAR_ALPHABET.charAt(index));
            Map<String, Object> nodeMap = Neo4jRowMapper.toMethodNodeMap(pathNodes.get(index));
            if (index == limit - 1) {
                patchSinkNode(nodeMap, dto);
            }
            row.put(var, nodeMap);
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(var);
        }
        row.put("relationship", relationship.toString());
        return JSONObject.toJSONString(row);
    }

    @SuppressWarnings("unchecked")
    private void patchSinkNode(Map<String, Object> nodeMap, VulnerabilityDTO dto) {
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
        return readArchiveEntryBytes(Files.newInputStream(artifactPath), entryPath, "");
    }

    private byte[] readArchiveEntryBytes(InputStream inputStream, String entryPath, String prefix) throws IOException {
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
                    return readAllBytes(zis);
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if ((lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".zip"))
                        && entryPath.startsWith(ArtifactPathNormalizer.normalize(fullPath + "!"))) {
                    byte[] nested = readAllBytes(zis);
                    byte[] found = readArchiveEntryBytes(
                            new ByteArrayInputStream(nested),
                            entryPath,
                            fullPath + "!");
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

    private byte[] readAllBytes(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }
}
