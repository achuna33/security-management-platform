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
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;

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
        // XML 文本只读一次：namespace 与 mbg-template 的 statement id 集合共用同一份文本
        String xmlText = isXmlFinding(dto.getFile()) && StringUtils.hasText(artifactFilename)
                ? readArtifactEntryText(artifactFilename, dto.getFile()) : "";
        String xmlNamespace = extractXmlNamespace(xmlText);
        List<Method> sinks;
        if (isMbgTemplateFinding(dto)) {
            // L2 锚脱节修复：模板聚合 finding 的 methodName="mbg-template" 在接口上必 0 命中，
            // 改为 namespace 下全部 statement 对应的接口方法作多锚（下游 queryMapperCallerGraphByMethodIds 原生支持多锚合并）
            sinks = resolveMbgTemplateSinkMethods(projectId, xmlNamespace, xmlText);
        } else {
            sinks = resolveSinkMethods(projectId, dto, xmlNamespace);
        }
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

    private static boolean isMbgTemplateFinding(VulnerabilityDTO dto) {
        return com.codeaudit.code_audit_backend.audit.detector.MyBatisSqlInjectionDetector.MBG_TEMPLATE_METHOD
                .equals(dto.getMethodName() == null ? "" : dto.getMethodName().trim());
    }

    /**
     * mbg-template 聚合 finding 的 sink 锚定（L2 修复）：XML namespace 即 mapper 接口 FQN，
     * statement id 与接口方法名一一对应（MyBatis 约定）。取接口方法集后按 XML 实际
     * 出现的 statement id 过滤；statement 解析失败时退化为接口全方法（上限保护）。
     * className 精确匹配（含内部类前缀），无同名歧义，不走打分/消歧。
     */
    private List<Method> resolveMbgTemplateSinkMethods(Long projectId, String xmlNamespace, String xmlText) {
        if (!StringUtils.hasText(xmlNamespace)) {
            return java.util.Collections.emptyList();
        }
        List<Method> interfaceMethods = methodRepository.findByProjectIdAndClassName(
                projectId, xmlNamespace.trim());
        if (interfaceMethods.isEmpty()) {
            return interfaceMethods;
        }
        Set<String> statementIds = extractStatementIds(xmlText);
        if (statementIds.isEmpty()) {
            log.info("[ArtifactFindingCallGraphResolver] mbg-template statement 解析为空，"
                            + "退化为接口全方法锚定 projectId={} namespace={} methodCount={}",
                    projectId, xmlNamespace, interfaceMethods.size());
            return capMethods(interfaceMethods);
        }
        List<Method> matched = new ArrayList<Method>();
        for (Method method : interfaceMethods) {
            if (method != null && method.getName() != null && statementIds.contains(method.getName())) {
                matched.add(method);
            }
        }
        if (matched.isEmpty()) {
            // 接口方法名与 statement id 不对齐（自定义实现/多参数 @Param 等）：仍退全方法，不放弃锚定
            log.info("[ArtifactFindingCallGraphResolver] mbg-template statement id 与接口方法零交集，"
                            + "退化为接口全方法锚定 projectId={} namespace={}", projectId, xmlNamespace);
            return capMethods(interfaceMethods);
        }
        return capMethods(matched);
    }

    /** 多锚保护：反枚举成本随锚数线性增长，超过上限只保留前 N 个（确定性顺序）。 */
    private static List<Method> capMethods(List<Method> methods) {
        int cap = 40;
        return methods.size() <= cap ? methods : new ArrayList<Method>(methods.subList(0, cap));
    }

    private static Set<String> extractStatementIds(String xmlText) {
        Set<String> ids = new LinkedHashSet<String>();
        if (!StringUtils.hasText(xmlText)) {
            return ids;
        }
        Matcher matcher = com.codeaudit.code_audit_backend.audit.detector.MyBatisSqlInjectionDetector
                .XML_STATEMENT_START_PATTERN.matcher(xmlText);
        while (matcher.find()) {
            String id = matcher.group(2);
            if (StringUtils.hasText(id)) {
                ids.add(id.trim());
            }
        }
        return ids;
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
        return disambiguateSameSimpleNameCandidates(new ArrayList<Method>(unique.values()), dto);
    }

    /**
     * TODO-195：同名混淆类消歧。简名兜底查询（className ENDS WITH '.l'）会同时命中
     * 多个包里的同名类——此前全部保留、每个候选都是遍历根，把无关类的调用链拼进
     * finding 的调用栈（AVUL-SAST-00017416 的 common.util.l / desreport.util.l 碰撞形态）。
     * 消歧规则：只保留顶部同分候选；顶部跨包时按 finding 文件路径推导的包匹配过滤；
     * 仍无法消歧（多包且无包信号）→ 宁缺勿错返回空（上层退单节点 fallback，不编造调用栈）。
     */
    private List<Method> disambiguateSameSimpleNameCandidates(List<Method> scored, VulnerabilityDTO dto) {
        if (scored.size() <= 1) {
            return scored;
        }
        int topScore = candidateScore(scored.get(0), dto);
        List<Method> top = new ArrayList<Method>();
        for (Method candidate : scored) {
            if (candidateScore(candidate, dto) == topScore) {
                top.add(candidate);
            }
        }
        Set<String> packages = new LinkedHashSet<String>();
        for (Method candidate : top) {
            String pkg = classPackage(candidate != null ? candidate.getClassName() : null);
            if (StringUtils.hasText(pkg)) {
                packages.add(pkg);
            }
        }
        if (packages.size() <= 1) {
            return top;
        }
        String filePackage = fileDerivedPackage(dto.getFile());
        if (StringUtils.hasText(filePackage) && packages.contains(filePackage)) {
            List<Method> packageMatched = new ArrayList<Method>();
            for (Method candidate : top) {
                if (filePackage.equals(classPackage(candidate != null ? candidate.getClassName() : null))) {
                    packageMatched.add(candidate);
                }
            }
            log.info("[ArtifactFindingCallGraphResolver] 同名类消歧：按文件路径包 {} 从 {} 个候选选定 {} 个",
                    filePackage, top.size(), packageMatched.size());
            return packageMatched;
        }
        log.warn("[ArtifactFindingCallGraphResolver] 同名类跨包碰撞无法消歧（候选包={} 文件包={}）——"
                        + "宁缺勿错，不构造调用链，退回单节点 fallback",
                packages, StringUtils.hasText(filePackage) ? filePackage : "(未知)");
        return new ArrayList<Method>();
    }

    /** 类 FQN 的包段（最后一个 {@code .} 或 {@code $} 之前）；无包返回空串。 */
    private static String classPackage(String className) {
        if (!StringUtils.hasText(className)) {
            return "";
        }
        int cut = Math.max(className.lastIndexOf('.'), className.lastIndexOf('$'));
        return cut > 0 ? className.substring(0, cut) : "";
    }

    /** finding 文件路径推导的包名（目录部分 '/'→'.'；无目录返回空串）。 */
    private static String fileDerivedPackage(String file) {
        String normalized = ArtifactPathNormalizer.normalize(file);
        if (!StringUtils.hasText(normalized)) {
            return "";
        }
        int slash = normalized.lastIndexOf('/');
        if (slash <= 0) {
            return "";
        }
        return normalized.substring(0, slash).replace('/', '.');
    }

    private String resolveXmlNamespace(VulnerabilityDTO dto, String artifactFilename) {
        if (dto == null || !isXmlFinding(dto.getFile()) || !StringUtils.hasText(artifactFilename)) {
            return "";
        }
        return extractXmlNamespace(readArtifactEntryText(artifactFilename, dto.getFile()));
    }

    private static String extractXmlNamespace(String xml) {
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
        // TODO-195：被 disambiguateSameSimpleNameCandidates 取代（保留顶部同分而非单选，
        // 同类重载须全部保留作遍历根）；方法保留仅供旧调用方兼容，勿在新代码使用。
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
        // TODO-195：包匹配加分——同名混淆类跨包碰撞时，finding 文件路径同包的候选优先
        String filePackage = fileDerivedPackage(dto.getFile());
        if (StringUtils.hasText(filePackage) && filePackage.equals(classPackage(candidateClass))) {
            score += 80;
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
        ZipInputStream zis = new ZipInputStream(inputStream, ZIP_ENTRY_NAMES);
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
